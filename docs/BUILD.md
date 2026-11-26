# Build

## Requirements

- **Docker** with the `ios-armv6-tc` image (freestanding armv6/iOS toolchain:
  `clang -target armv6-apple-ios4.2`, `arm-apple-darwin11-ld`, `ldid`).
- **Python 3** on the host — for `verify_bin.py`, which runs *after* the
  container step (`pad_eof.py` runs inside the container, in the link recipe).
- **macOS host `cc`** with CoreText/CoreGraphics/ImageIO (and `sips`) — only used
  for optional asset regeneration (`make icon` via `prefs/gen_icon`, `make assets`
  via `picker/gen_assets`, and `make preview`). Committed `picker/assets.h` and
  `prefs/N72Boot.png` let Linux CI run `make all` without macOS frameworks.

No host cross-toolchain is needed — all armv6 binaries compile inside the
container.

## Shipping build (`kern_sploit.bin` + `picker.bin` + `prefs` + `mkimg`)

```sh
make clean
make all
```

This builds and signs:
- `kern_sploit.bin` (Linux handoff + interactive picker enabled by default, verified by `verify_bin.py kern_sploit.bin`)
- `picker.bin` (verified by `verify_bin.py picker.bin`)
- `prefs/N72Boot.bundle/` (Settings PreferenceBundle + committed `prefs/N72Boot.png`)
- `n72-mkimg` (freestanding iOS `/private/var/linux.img` preallocator)

Compare the build outputs against the recorded hashes:

```sh
md5 -q kern_sploit.bin picker.bin prefs/N72Boot.bundle/N72Boot n72-mkimg
```

| Artifact / Variant | MD5 | Status |
| --- | --- | --- |
| `kern_sploit.bin` (shipping default) | `91b33a7b421de494e18ef2fa64d0f294` | Built & contract-verified |
| `picker.bin` | `5084121707f31afde88b877347826a74` | Device-verified |
| `prefs/N72Boot.bundle/N72Boot` | `a9b049a57a04190ac9a4f9fcd13586c6` | Device-verified |
| `n72-mkimg` | `da1f2f83d2f31d52857c1cf7197a5246` | Built & verified |

> **Gotcha:** `MARKFLAGS` is not a make dependency, so an incremental rebuild
> after toggling `-DDEBUG=1` can silently report "Nothing to be done". Always run
> `make clean` first when changing `MARKFLAGS`. When a relink *does* happen
> without `-DDEBUG`, `verify_bin.py` catches any `IOLog` address or breadcrumb
> strings left in by a stale debug object. Also, `verify_bin.py` keys its
> fixed-address contract on the *basename* `kern_sploit.bin` — always verify
> under that name.

## Build flags (`MARKFLAGS`)

| Flag | Meaning |
| --- | --- |
| *(none)* | Default build: Linux handoff + interactive `/sbin/n72-picker` enabled |
| `-DDEBUG=1` | Compile kernel-log breadcrumbs back into `payload.S` (`IOLog` trace line, register dump, arm-path checkpoints). A default build (or `-DDEBUG=0`) has none (diagnostics only, not for deployment) |

## Component targets

### Interactive picker (`picker/`)

`picker.bin` is a freestanding armv6 userland binary deployed to
`/sbin/n72-picker` (see [`docs/PICKER.md`](PICKER.md)). Its pre-rasterized
fonts and icons live in the committed header `picker/assets.h`.

```sh
make picker          # picker.bin (+ verify_bin.py)
make btnprobe        # live IOHIDEvent probe -> picker/btnprobe.bin
make assets          # regenerate picker/assets.h on macOS (CoreText/CoreGraphics)
make preview         # render 4 host preview frames -> picker/preview_*.png
```

`picker/gen_assets` compiles natively on macOS using CoreText and CoreGraphics
(no Python `PIL`/`Pillow` dependency); `make preview` converts the rendered PPM
frames with `sips`.

### iOS Settings PreferenceBundle (`prefs/`)

```sh
make prefs           # builds prefs/N72Boot.bundle/ and prefs/N72Boot.png
```

`prefs/N72Boot.c` compiles with `-fPIC` inside `ios-armv6-tc` and links as
`MH_DYLIB` (`-dylib`) against `prefs/libSystem.tbd` and `prefs/libobjc.tbd`,
then signs with `ldid -S`. `prefs/gen_icon` renders the 29×29 `N72Boot.png`
Settings icon on macOS using CoreGraphics and ImageIO.

## Verification

**`verify_bin.py`** runs automatically after linking `kern_sploit.bin` and
`picker.bin`. For `kern_sploit.bin`, it asserts the fixed-address contract,
wrapper bytes, five patch-table triples, clean-room `_sb_hook` contract,
trampoline literals, and release kernel-log hygiene (no `windows forced`
breadcrumb, and unless `-DDEBUG=1` / `-DDEBUG` is passed, no `IOLog` address
in `__TEXT` and no payload breadcrumb string; see
[`docs/ARCHITECTURE.md`](ARCHITECTURE.md) §6). For `picker.bin`, it asserts
`entry == start`, disjoint segment file ranges within EOF, and the absence of
`_task_for_pid`/`_vm_write`. It prints `OK`/`FAIL` per file:

```sh
python3 verify_bin.py kern_sploit.bin picker.bin
```

**`static_check.py`** performs 34 independent checks against the stock 8C148
`kernelcache.dec`, `kern_sploit.bin`, and `picker.bin` (not wired into
`make`). It reads from the current directory (`kernelcache.dec` is
overridable via argv):

- `kernelcache.dec` — stock 8C148 kernel (sha256 `93ccc8e1…`)
- `kern_sploit.bin` — built loader
- `picker.bin` — built picker (additionally checks `len < 0x20000`)

```sh
python3 static_check.py [kernelcache.dec]
```

`static_check.py` re-verifies the five patch words, `sb_eval` prologue, clean-room
`_sb_hook`, and the `PE_halt_restart` slot against the stock 8C148 kernel image,
but deliberately does not re-derive the trampoline's PC-relative literal reach
(that is verified manually with a disassembler during review).

## Toolchain notes

- `clang -target armv6-apple-ios4.2 -c` for `.s`/`.S`/`.c` (`.S` uses
  `-x assembler-with-cpp` so `MARKFLAGS` reach the preprocessor).
- `kern_sploit.bin` links with `arm-apple-darwin11-ld -arch armv6 -ios_version_min 4.2 -no_pie -e start`
  and the fixed `__TEXT` layout flags (`-segaddr __TEXT 0xc000 -seg_page_size __TEXT 0x4000 -sectalign __TEXT __text 0x4000`,
  see [`docs/ARCHITECTURE.md`](ARCHITECTURE.md) §6). Keeping the linker's native
  `0x4000` page size for both `-seg_page_size` and `-sectalign` prevents `__TEXT`
  file ranges from overlapping `__DATA`/`__LINKEDIT`.
- `ldid -S` signs each Mach-O; `pad_eof.py` normalizes segment file ranges
  within EOF (currently a no-op with the `0x4000` layout).
- ARMv6 has no hardware integer divide, so `picker.c`'s runtime divisions
  (monotonic clock and countdown bar) emit `___udivsi3`/`___udivdi3` calls. On
  iOS 4.2.1 (8C148) these helpers are exported by `/usr/lib/libgcc_s.1.dylib`
  (not `libSystem.B.dylib`) and are provided via `picker/libgcc_s.tbd`.
- A `-DDEBUG=1` build makes the linker emit benign `ARM function not 4-byte
  aligned: log_*` warnings for breadcrumb strings; a release build has no
  `log_*` strings and no such warnings.
