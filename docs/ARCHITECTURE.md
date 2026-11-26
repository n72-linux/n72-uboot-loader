# Architecture — the iOS → U-Boot handoff

The loader (`/usr/lib/kern_sploit`) combines two halves in one binary, paired
with two optional userland companions (`/sbin/n72-picker` and
`N72Boot.bundle`):

1. **`kern_sploit.c`** — a *userspace* PID-1 orchestrator. It relaxes sysctls,
   optionally invokes `/sbin/n72-picker`, reads and validates the two images,
   and triggers the kernel payload with a crafted `mount(2)`. It never touches
   kernel memory directly.
2. **`payload.S`** — the *kernel* payload and the reboot trampoline. It runs in
   kernel context (via the HFS-overflow entry), applies patches, installs the
   sandbox hook, stages the images, hooks the reboot path, and — at the end of
   `reboot(2)` — turns the MMU off and enters U-Boot.
3. **`picker/picker.c` + `prefs/N72Boot.c`** — isolated userland UI for
   selecting iOS 4.2.1 vs Alpine Linux at boot and configuring defaults in iOS
   Settings (detailed in [`docs/PICKER.md`](PICKER.md)).

## 1. How kern_sploit is loaded

XNU's init hardcodes `/sbin/launchd` as PID 1. On the jailbroken device that
binary is the crafted launchd, whose dyld initializers (constructors) `exec`
`/usr/lib/kern_sploit`. `kern_sploit` therefore runs *as PID 1, before the real
launchd starts any service*. The real launchd is preserved on disk as
`/sbin/punchd.real`.

The crafted launchd is unchanged jailbreak infrastructure — not code in this
repo — so the exploit chain proper begins at `kern_sploit`.

Three on-disk inputs are assumed by the exploit chain (external jailbreak
infrastructure, not contained in this repo):

- **`/sbin/launchd`** — the crafted fake launchd (`ios-launchd`): a `0x8c`-byte
  text section plus a 16 KiB `__mod_init_func` array that `exec`s
  `/usr/lib/kern_sploit`.
- **`/sbin/punchd.real`** — the backed-up stock `launchd`, exec'd directly by
  `kern_sploit` on the iOS path after `/sbin/n72-picker` exits.
- **`/usr/lib/hfs_mdb`** — the crafted MDB (`ios-hfs_mdb`, md5 `73ed5130…`,
  1536 B) that the `mount("hfs")` volume-name overflow is built around.

## 2. The kernel entry: HFS volume-name overflow

The actual kernel-code execution happens inside `kern_sploit`: it attaches
`/usr/lib/hfs_mdb` to `/dev/vn0` and issues `mount("hfs", …)` against the
crafted volume. The HFS volume-name stack overflow redirects the kernel to
`PC = 0x00010001`, which lands in `start.s`'s wrapper, which calls the payload.

Because that entry address is fixed, the binary must honor a precise layout
(see §6). `verify_bin.py` asserts it after every build.

## 3. The orchestrator (`kern_sploit.c`)

```text
1. sysctl relax:  security.mac.proc_enforce=0, security.mac.vnode_enforce=0,
                  vm.cs_validation=0         (checked; all three)
2. vn0 attach /usr/lib/hfs_mdb   (0xC00C4600 ABI)
3. fast header pre-check (check_linux_images) across
   /kloader and /usr/lib/n72boot, then fork/exec /sbin/n72-picker
   (65 s watchdog): exit 1 → continue to Linux;
   exit 0 / missing / crash / timeout → iOS path
4. read + full validate /kloader/{u-boot.bin, fitImage}   (fallback /usr/lib/n72boot)
   - u-boot.bin: first word is an ARM branch (0xEA......), ≥4 B, ≤1 MiB,
                 contains an untethered `bootm 0x09000000` `bootcmd`, does NOT
                 start `bootcmd` with `"bootcmd=dfu"`
   - fitImage:   FIT magic (D00DFEED), BE totalsize ≤ file length, ≤8 MiB
5. fill bootreq; mount("hfs")  →  payload.S runs
6. on success: teardown the crafted vn0/hfs volume, sync, reboot(2)
   on iOS choice or failure: mode-0 mount (patches only), restore vnode_enforce=1,
               exec /sbin/punchd.real (real launchd)
```

The `vn0` attach happens **before** image loading, and on the Linux path the
crafted volume is torn down (`teardown_crafted_volume()`: force-unmount `/mnt`,
`VNIOCDETACH`) *before* `sync`/`reboot(2)` — leaving the overflow-crafted MDB
mounted during shutdown's `sync`+`vfs_unmountall` is the prime cause of
mid-shutdown hangs.

**Gate.** Runtime gating requires both images to exist and pass header
validation (`check_linux_images()`), after which `/sbin/n72-picker` selects
the OS (reading optional defaults from `/kloader/boot.cfg`).
The legacy `/kloader/GO` marker is **not read**.

## 4. The kernel payload (`payload.S`)

### 4.1 Verified word patches

Five kernel words are patched. Each entry stores the *expected stock word*; a
live word matching neither stock nor replacement is skipped (firmware-guard).
Three of the five are instruction words, two are `__DATA` words
(`cs_enforcement_disable`, `security.mac.proc_enforce`); every store is flushed
and I-cache-invalidated.

| VA | stock | → | replacement | effect |
| --- | --- | --- | --- | --- |
| `0x803B508C` | `E3A04000` | → | `E3A04001` | AMFI trust word |
| `0x801DC5D0` | `D00B2800` | → | `47702001` | `PE_i_can_has_debugger` |
| `0x80183E08` | `D10B2C00` | → | `E00B2C00` | `task_for_pid` pid-0 branch |
| `0x8024CAC4` | `00000000` | → | `00000001` | `cs_enforcement_disable` |
| `0x80267038` | `00000001` | → | `00000000` | `security.mac.proc_enforce` |

The sandbox hook is installed from clean-room `kern_sploit/sb_hook.S` (`#include "sb_hook.S"`,
symbols `_sb_hook`..`_sb_hook_end`): `_kalloc(0x1000)`, copy the hook, relocate the
`0xBEEFFACE` sentinel to `0x803D1BA0`, then rewrite a 12-byte detour (`ldr pc`/`bx` +
pointer) at `0x803D1B94`.

**Logging.** The payload's kernel-log breadcrumbs (`IOLog`: the trace line,
the TTBR1/TTBCR/SCTLR/DACR dump, and the arm-path checkpoints) exist only in
`DEBUG` builds (`-DDEBUG=1`, see `docs/BUILD.md`). A release build makes no
`IOLog` call and writes nothing to `dmesg`; its result is the `bootreq`
`status`/`err` pair.

### 4.2 The `bootreq` protocol

The orchestrator and payload communicate through a `struct bootreq` at a
link-time-fixed VA (`payload.S` resolves `_bootreq` at link time; offsets are
kept in sync with `kern_sploit.c` by hand and pinned there with a
`_Static_assert`):

| field | off | meaning |
| --- | --- | --- |
| `magic` | +0 | `0x4E37324B` |
| `mode` | +4 | `0` patch-only · `1` stage+arm · `2` disarm |
| `uboot_va` / `uboot_len` | +8/+12 | userspace VA of the U-Boot image |
| `fit_va` / `fit_len` | +16/+20 | userspace VA of the FIT image |
| `status` / `err` | +24/+28 | payload → userspace result |
| `kmem_va` / `kmem_len` | +32/+36 | staging block (kernel VA + length) |
| `saved0` | +40 | saved `PE_halt_restart` pointer |
| `armed` | +44 | hook-armed flag |
| `trace` | +48 | userspace progress code (the payload logs it in `DEBUG` builds) |
| `stag_pa` | +52 | staging block physical address |

`trace` codes: `1` start · `2` relaxed · `3` vn0 · `10` u-boot loaded · `11`
u-boot ok (defined, never set) · `12` fit ok · `20` arming · `21` mount
returned · `30` rebooting · `31` **reboot returned** (hook did not hold).

**Mode 1 (arm)** — the Linux path:

- `IOMallocContiguous` staging, 16 KiB-aligned: private L1 table at `+0`,
  trampoline at `+0x4000`, FIT + U-Boot images at `+0x5000`.
- The allocator's physical address is used as reported and checked
  arithmetically before anything is written through it: 16 KiB alignment,
  `0x08000000 <= stag_pa`, `stag_pa + len <= 0x10000000`, and no overlap with
  the copy destinations `[0x09000000, +fit_len)` and `[0x0B000000,
  +uboot_len)`. A failed check frees the block and fails the arm
  (`err = 4`). There is no page-table walk (see §5, invariant 2).
- Two unused TTBR1 fault slots (`L1[0x880..0x881]`) are claimed to map the
  1 MiB-aligned window(s) containing the block (1–2 MiB, always covering the
  L1 and trampoline) as an **executable alias** (`AP=01, XN=0`) — the
  trampoline runs at `tramp_va` (the `0x88000000`-based alias) so iOS's own
  linear map is never modified and no unowned physical page is written.
- The trampoline's header slots (patch markers) are filled from `bootreq`.
- The kernel's `PE_halt_restart` **function-pointer global** at `0x80266500` is
  redirected to the trampoline. That hook is a `__DATA` write — no kernel text
  is patched to install it. (The word patches and the sandbox rewrite above do
  patch text/`__DATA`.) The live handler is saved in `bootreq.saved0` for
  rollback, and every post-allocation failure rolls the pointer back and frees
  the block.

**Mode 2 (disarm)** — restore `saved0`, release the claimed alias slots, and
free the staging block. This is the recovery path if `reboot(2)` unexpectedly
returns. Because `teardown_crafted_volume()` detaches `/dev/vn0` prior to
`reboot(2)`, `disarm_request()` re-attaches `vn0` (best effort) before issuing
the mode-2 `mount`, then tears the crafted volume back down. If the disarm
still fails (`status != ST_DONE`), PID 1 freezes safely rather than continuing
with a live hook.

## 5. The reboot trampoline (the handoff)

`reboot(2)` runs the full IOKit shutdown (notifications, sync, unmount). Its last
act is `(*PE_halt_restart)(kPERestartCPU)` — now our trampoline. Sequence, in
order (`payload.S:_reboot_tramp`):

```text
cpsid ifa                          # IRQ/FIQ masked (the WDT kext's re-arm stops)
build private L1 at l1_va          # 4096 fault entries; DRAM 1:1 (0x080..0x0FF);
                                   # WDT device section 0x3C8; alias 0x880..0x881
clean the new table to RAM
FCSEIDR=0; enable domain 0; TTBR0=l1_pa; TTBCR=0; unlock+TLBIALL;
  DACR = all-client; BTAC flush
bx tramp_pa+offset                 # identity switch: now VA == PA, own table
WDT 0x3C800000 = 0                 # FIRST post-switch act (that VA is mapped only
                                   # by the private L1; the iOS kext re-arms the
                                   # watchdog every ~0.25 s, and cpsid stopped it)
copy fitImage  → PA 0x09000000
copy u-boot    → PA 0x0B000000
whole D-cache clean+inv
I-cache inval ×4 + 11 NOPs (erratum 411920); DSB; TLB invalidate
SCTLR = (SCTLR & 0xEF3FC7FA) | A   # M/C/Z/I/V/U/XP/TR off, A on
r0-r3 = 0
bx 0x0B000000                      # ARM state, the iBSS "go" contract
```

### Handoff invariants (the reset-loop fixes, and the remaining guards)

1. **Owned-memory staging.** Writing a 16 KiB L1 + trampoline into unowned
   physical addresses (e.g. `0x09F00000`/`0x09F10000`) while iOS runs risks
   colliding with live kernel pages. Hosting L1 + trampoline + images in one
   `IOMallocContiguous` block, mapped executable via the claimed TTBR1 fault
   slots, keeps iOS intact until the hook fires. (`ml_io_map` is uncached
   device memory without page reservation, so it cannot stage directly.)
2. **Staging guards are arithmetic; there is no page-table walk.** XNU maps
   DRAM with 16 MiB *supersections* (`desc[18]=1, [1:0]=0b10`). The staging
   PA comes from `IOMallocContiguous`'s out-parameter — the kernel's own
   translation of the VA it returned — so re-walking the tables by hand would
   only re-derive that answer (and used to refuse good blocks whose L2 table
   sat outside the `[0x810..0x81F]` linear window). What bounds the owned
   block is the arithmetic: 16 KiB alignment, `0x08000000 <= stag_pa` and
   `stag_pa + len <= 0x10000000`, and no overlap with the copy destinations.
3. **Cache/TLB coherence + exact flush length.** The `.pool` is placed *before*
   the relocated trampoline, and the flush uses the real
   `(_reboot_tramp_end - _reboot_tramp)` length (`0x22c` B); a `DSB` sits between
   the D-cache clean and `TLBIMVA`.
4. **`SCTLR.XP` (bit 23) and `V` (bit 13).** iOS runs `XP=1`/`V=1`. U-Boot's
   section descriptors set bit 4, which `XP=1` reads as `XN=1` → prefetch-abort
   loop. The mask `0xEF3FC7FA` clears `M C Z I V U XP TR`.
5. **Early WDT disarm.** `AppleS5L8900XWatchDogTimer` (`0x3C800000`, always
   clocked) uses `0` to disable; the trampoline writes it immediately after the
   identity switch (the first point that VA is mapped).

## 6. Fixed-address contract (the build law)

The HFS overflow forces `_payload` to land at VM `0x10002`. Linker flags that
satisfy this (`ld64-957.1`, measured):

```text
-segaddr __TEXT 0xc000 -seg_page_size __TEXT 0x4000 -sectalign __TEXT __text 0x4000
```

`verify_bin.py` asserts: entry (`LC_UNIXTHREAD` pc) == `start`; prefix bytes
`e1 a0` at `0x10000`; `_payload` at `0x10002`; the wrapper bytes at
`0x10002..0x10016`; `_real_payload` at `0x10038` (with its `push {r4-r8,lr}`
prologue); every segment file range within EOF and pairwise disjoint; the
clean-room `_sb_hook` symbol/size/sentinel; all five patch-table triples present;
`_bootreq` present; the trampoline word0 == `cpsid ifa`, its size in `(0,0x300)`,
and the U-Boot-entry / `0xEF3FC7FA`-mask / `PE_halt_restart` / alias-VA /
alias-descriptor literals present; no `windows forced` breadcrumb; and —
unless `-DDEBUG=1` (or `-DDEBUG`) is among its arguments — no `IOLog` call
address in `__TEXT` and no payload breadcrumb string, i.e. a release build logs
nothing. (The DACR literal and the `+0x08` magic are checked by
`static_check.py`, not here; position-independence is verified manually during
review, not machine-checked.)

## 7. Interactive picker & Settings bundle

- **Boot-time picker (`/sbin/n72-picker`):** freestanding armv6 binary spawned
  by PID 1 via `fork()` + `execve()`. Draws the 320×480 menu through
  `IOMobileFramebuffer` / `CoreSurface` (supporting both `BGRA` and `L565`
  surfaces, strictly lock → blit → unlock per frame), reads hardware buttons
  via `IOHIDEventSystem` (Consumer Page `0x0C`: Power `0x30`, Home `0x40`,
  Vol+ `0xE9`, Vol- `0xEA`), parses `/kloader/boot.cfg` read-only, and exits
  `0` (iOS) or `1` (Linux). Fails closed to `0` on any display/HID error.
- **iOS Settings bundle (`prefs/N72Boot.bundle`):** freestanding `MH_DYLIB`
  PreferenceBundle registering `N72BootListController : PSListController` via
  `libobjc` at load time (with an explicit `-(NSBundle *)bundle` override),
  installed under PreferenceLoader as **OS Picker**. Reads and updates
  `/kloader/boot.cfg` (owned `mobile:admin 0644`, while `/kloader/` remains
  `root:admin 0755`).

See [`docs/PICKER.md`](PICKER.md) for the full ABI, coordinates, button map,
and Settings bundle implementation details.

## 8. Physical memory layout (128 MiB, `0x08000000–0x0fffffff`)

| PA range | Size | Owner |
| --- | --- | --- |
| `0x08000000–0x08000fff` | 4 KiB | LLB deep-sleep wake stub/token |
| `0x09000000–0x09ffffff` | 16 MiB | FIT image (`bootm 0x09000000`) |
| `0x0a000000–0x0a0fffff` | 1 MiB | uncached DWC2 EP0 SETUP buffer (DFU builds) |
| `0x0b000000–0x0b0fffff` | 1 MiB | U-Boot load/entry (`bx 0x0B000000`) |
| `0x0fc00000–0x0fc95fff` | 600 KiB | Boot CLCD framebuffer (`no-map`; `0x0fc96000–0x0fffffff` is Linux RAM) |

## 9. Design rationale

- **Images are staged in kernel context**, not via the userspace kernel-task
  port: `vm_write` through the task port is not a physical write, and
  `task_for_pid(0)` needs an AMFI entitlement nothing grants at PID 1.
- **The handoff is `reboot(2)` + the `PE_halt_restart` data-pointer hook**, not
  an `IOPMSleepSystem` sleep/wake: the root power domain refuses sleep until a
  boot-complete notification nothing sends at PID 1 (`0xE00002BC`). The hook is
  a restorable `__DATA` write — no IOKit sleep stack, no scheduled wake.
- **The picker runs in an isolated child process**, not in PID 1: any `IOKit`
  or `CoreSurface` crash, signal, or hang is contained by `waitpid` + a 65 s
  watchdog so PID 1 always retains control and can boot stock iOS 4.2.1.
