# n72-uboot-loader

Untethered iOS 4.2.1 → U-Boot handoff, interactive boot-time OS picker, and
iOS Settings preference bundle for the iPod touch 2G MC (`N72AP`, Samsung
`S5L8720`, ARM1176JZF-S, 128 MiB DRAM at `0x08000000–0x0fffffff`).

At power-on, `/usr/lib/kern_sploit` runs as PID 1, checks for valid U-Boot and
Linux FIT images, and launches `/sbin/n72-picker` on the boot framebuffer so
you can choose **iOS 4.2.1** or **Alpine Linux** using the hardware buttons.
Choosing Linux stages U-Boot and the FIT image into owned kernel memory, hooks
the kernel's reboot path, and drops through a trampoline that disables the MMU
and jumps straight into U-Boot — no computer, DFU, or USB cable required.

U-Boot and the Linux FIT image themselves are maintained in separate
repositories and placed in `/kloader/` on the device.

## Boot chain

```text
power-on → SecureROM → LLB → iBoot → stock iOS 4.2.1 kernelcache (untouched)
  → /sbin/launchd  (crafted launchd, dyld initializers)
       └─ exec /usr/lib/kern_sploit  (PID 1)
            1. sysctl relax  (proc_enforce, vnode_enforce, cs_validation)
            2. vn0 attach /usr/lib/hfs_mdb  (0xC00C4600 ABI)
            3. check image headers, then fork/exec /sbin/n72-picker
                  - exit 1 → Linux chosen; exit 0 / error / watchdog → iOS
            4. read + validate /kloader/{u-boot.bin, fitImage}
            5. mount("hfs")  → kernel payload runs (payload.S):
                 - verified word patches + sandbox hook
                 - mode 1 (arm): stage images in owned memory,
                   hook PE_halt_restart (0x80266500, a __DATA fn-ptr global)
            6. teardown crafted volume, sync, reboot(2)
  → kernel shutdown ends in (*PE_halt_restart)(kPERestartCPU) = trampoline
       (copy images to fixed windows, cache/TLB maintenance, MMU teardown)
  → bx 0x0B000000  (U-Boot)
  → U-Boot: bootm 0x09000000 → Alpine Linux
```

When iOS is chosen (or when images are missing/refused, or the picker fails or
times out), PID 1 performs a patch-only mount, restores `vnode_enforce=1`, and
execs `/sbin/punchd.real` (the real `launchd`) directly.

## What decides iOS vs Linux

- **Default behavior:** `make all` builds `kern_sploit.bin` (with the Linux
  handoff and interactive picker enabled unconditionally; `-DDEBUG=1` via
  `MARKFLAGS` is optional for kernel-log breadcrumbs), `picker.bin`, `prefs`,
  and `n72-mkimg`.
- **Run time:** `check_linux_images()` verifies plausible headers for *both*
  `u-boot.bin` and `fitImage` in `/kloader` (primary) or `/usr/lib/n72boot`
  (fallback). If either image is missing or invalid in both roots, the picker
  is skipped and stock iOS boots directly.
- **Picker:** when both images look valid, `/sbin/n72-picker` renders the menu
  (`Vol +/-` moves, `Home`/`Power` boots, holding `Vol-` at startup forces iOS)
  and exits `1` for Linux or `0` for iOS. Any error, crash, or 65 s watchdog
  expiry fails closed to iOS.
- **Settings:** `/kloader/boot.cfg` sets the default entry (`default=ios|linux`)
  and countdown (`timeout=0..30`). On iOS 4.2.1, the included **OS Picker**
  Settings pane (`prefs/N72Boot.bundle`) edits `/kloader/boot.cfg` directly.

The legacy `/kloader/GO` marker is **not read**.

## Components

| Path | Role |
| --- | --- |
| `kern_sploit/kern_sploit.c` | PID-1 orchestrator: sysctl relax, image validation, picker `fork`/`exec`, mount trigger, reboot |
| `kern_sploit/payload.S` | Kernel payload: verified word patches, sandbox hook, `bootreq` handling, reboot trampoline |
| `kern_sploit/start.s` | Fixed-layout crt0 + HFS-overflow entry wrapper (`_payload` at VM `0x10002`) |
| `kern_sploit/sb_hook.S` | Clean-room sandbox hook (`#include`d by `payload.S`, `_sb_hook`..`_sb_hook_end`) |
| `kern_sploit/libSystem.tbd` | Minimal armv6/iOS 4.2.1 linker stub for `kern_sploit.bin` |
| `picker/picker.c` | Interactive OS menu: `CoreSurface` blit, `IOHIDEventSystem` input, `/kloader/boot.cfg`, `-DHOST_PREVIEW`, `--dry-run` |
| `picker/start.s` | Minimal armv6 crt0 for freestanding userland binaries |
| `picker/btnprobe.c` | Live `IOHIDEvent` probe (prints `(type, page, usage, down)` over SSH) |
| `picker/gen_assets.c` | macOS CoreText/CoreGraphics host tool generating `picker/assets.h` |
| `picker/assets.h` | Generated `static const` 8-bit alpha fonts (18 pt / 12 pt) and 40×40 icons |
| `picker/libSystem.tbd` | `libSystem.B.dylib` linker stub for `picker.bin` / `btnprobe.bin` |
| `picker/libgcc_s.tbd` | `libgcc_s.1.dylib` linker stub for ARMv6 integer-divide helpers (`___udivsi3`, `___udivdi3`, etc.) |
| `prefs/N72Boot.c` | iOS 4.2.1 Settings PreferenceBundle (`N72BootListController : PSListController`, `MH_DYLIB`) reading/writing `/kloader/boot.cfg` |
| `prefs/Info.plist`, `prefs/N72Boot.plist`, `prefs/entry.plist` | Bundle metadata, `PSListController` specifiers, and PreferenceLoader entry (**OS Picker**) |
| `prefs/gen_icon.c` | macOS CoreGraphics host tool generating the 29×29 `N72Boot.png` Settings icon |
| `prefs/libSystem.tbd`, `prefs/libobjc.tbd` | Linker stubs for `prefs/N72Boot` |
| `mkimg/n72-mkimg.c`, `mkimg/start.s`, `mkimg/libSystem.tbd` | Freestanding iOS preallocator building root `n72-mkimg` for `/private/var/linux.img` |
| `Makefile` | Builds `kern_sploit.bin`, `picker.bin`, `prefs/N72Boot.bundle`, `n72-mkimg`, `btnprobe`, `assets`, `icon`, and host previews |
| `verify_bin.py` | Post-build contract verifier (fixed addresses, wrapper bytes, patch table, clean-room `_sb_hook`, trampoline literals, release log hygiene, picker import checks) |
| `static_check.py` | Independent 34-check validator against stock 8C148 `kernelcache.dec`, `kern_sploit.bin`, and `picker.bin` |
| `pad_eof.py` | Ensures Mach-O segment file ranges stay within EOF |
| `payload_diff.py` | Review tool: normalized disassembly of `_real_payload` plus trampoline/hook SHA-1 hashes |

## Verified artifacts

All binaries below are built from this tree and verified on `N72AP` (iOS 4.2.1 `8C148`):

| Artifact | Deploy path | Size | MD5 | Status |
| --- | --- | --- | --- | --- |
| `kern_sploit.bin` | `/usr/lib/kern_sploit` | `53328` (`0xd050`) | `91b33a7b421de494e18ef2fa64d0f294` | Built & contract-verified |
| `picker.bin` | `/sbin/n72-picker` | `86208` (`0x150c0`) | `5084121707f31afde88b877347826a74` | Device-verified |
| `prefs/N72Boot.bundle/N72Boot` | `/Library/PreferenceBundles/N72Boot.bundle/N72Boot` | `35104` (`0x8920`) | `a9b049a57a04190ac9a4f9fcd13586c6` | Device-verified |
| `n72-mkimg` | *(host / transient iOS helper)* | `51184` (`0xc7f0`) | `da1f2f83d2f31d52857c1cf7197a5246` | Built & verified |

Historical baseline (pre-cleanup, no picker): `kern_sploit` `53264` B (`0xd010`),
MD5 `741734f63334331ed5b6f6fbe2d74928` (device-verified Linux handoff).

For a complete untethered Linux boot, these pair with `/kloader/u-boot.bin`
(tested with MD5 `4a57ab9472250ac8fa58acfba74a8f07`, enabling PMU LDO3 touch
power; initial bring-up `6028e8ce…`) and `/kloader/fitImage` (tested with
Alpine FIT MD5 `a07317699cffbf62a462ddcd2808d2fd`, `zephyr2` `vdd-supply`;
initial bring-up `c2bb350f…`).

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — iOS → U-Boot handoff
  contract: loader, kernel payload, patch table, `bootreq` protocol, reboot
  trampoline, memory map, and fixed-address build law.
- [`docs/PICKER.md`](docs/PICKER.md) — interactive OS picker and Settings
  PreferenceBundle: visual layout, `CoreSurface`/`IOHIDEventSystem` ABI,
  verified button codes, `/kloader/boot.cfg`, and `N72Boot.bundle` internals.
- [`docs/BUILD.md`](docs/BUILD.md) — toolchain, build commands, flags,
  verified hashes, and validation scripts.
- [`docs/DEPLOY.md`](docs/DEPLOY.md) — live-iOS SSH and DFU SSH-ramdisk
  deployment, Settings bundle setup, MD5 verification, and rollback.
