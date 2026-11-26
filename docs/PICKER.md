# Interactive OS Picker & Settings Bundle

Design and ABI reference for the boot-time interactive OS picker (`/sbin/n72-picker`) and its iOS 4.2.1 Settings PreferenceBundle (`N72Boot.bundle`, displayed as **OS Picker**). Every ABI constant, framework symbol, linker flag, coordinate, and button usage below has been verified on iPod touch 2G MC (`N72AP`, iOS 4.2.1 `8C148`).

---

## 1. Design Constraints & Safety Invariants

1. **Process isolation:** `kern_sploit.bin` (deployed to `/usr/lib/kern_sploit`, PID 1) and `picker.bin` (deployed to `/sbin/n72-picker`, spawned via `fork()` + `execve()`) are separate binaries. UI, framebuffer, and `IOKit` code never run in PID 1.
2. **Fixed-address isolation:** `kern_sploit/start.s`, `kern_sploit/payload.S`, and `kern_sploit/sb_hook.S` are independent of the picker; the fixed-address HFS-overflow contract (`_payload` at VM `0x10002`, `_real_payload` at `0x10038`) is unchanged.
3. **Freestanding C (no iOS SDK headers):** `kern_sploit.c`, `picker.c`, `btnprobe.c`, and `prefs/N72Boot.c` compile inside the `ios-armv6-tc` Docker container (`clang -target armv6-apple-ios4.2 -O1 -fno-stack-protector`) with explicit prototypes and minimal `.tbd` linker stubs.
4. **Strictly read-only at boot:** Neither `picker.bin` nor `kern_sploit.bin` writes to `/` or `/kloader/`. (`/private/var` is not mounted at PID-1 time.)
5. **Fail-closed to stock iOS 4.2.1:** PID 1 never exits or crashes; any picker exec error, framebuffer/HID failure, signal, or 65 s watchdog timeout falls back cleanly to `/sbin/punchd.real` (the real `launchd`).
6. **Pure userland picker:** `picker.bin` must stay under `0x20000` bytes (128 KiB, verified by `static_check.py`) and must never import `_task_for_pid` or `_vm_write` (verified by both `verify_bin.py` and `static_check.py`).
7. **Framebuffer lock hygiene:** Never hold `CoreSurfaceBufferLock` while waiting for input or sleeping. Every frame follows a short `lock → blit → unlock` cycle (< 2 ms).

---

## 2. Freestanding Startup & Linker Stubs (`picker/`)

### 2.1 `picker/start.s`

14-line armv6 crt0 that forwards `argc`/`argv`/`envp` to `_main`, enforces 8-byte stack alignment, and calls `_exit`:

```asm
    .text
    .globl start
    .align 2
start:
    ldr r0, [sp]
    add r1, sp, #4
    add r2, r1, r0, lsl #2
    add r2, r2, #4
    bic sp, sp, #7
    bl _main
    bl _exit
1:  b 1b
```

### 2.2 Linker Stubs (Verified Against 8C148 `dyld_shared_cache_armv6`)

- **`picker/libSystem.tbd`** (`/usr/lib/libSystem.B.dylib`, `current-version: 125.2.11`):
  `_printf`, `_puts`, `_memset`, `_memcpy`, `_open`, `_close`, `_read`, `_exit`, `__exit`, `_usleep`, `_dlopen`, `_dlsym`, `_dlclose`, `_mach_task_self_`, `_mach_absolute_time`, `_mach_timebase_info`, `dyld_stub_binder`.
- **`picker/libgcc_s.tbd`** (`/usr/lib/libgcc_s.1.dylib`, `current-version: 1.0`):
  `___udivsi3`, `___udivdi3`, `___divsi3`, `___divdi3`, `___modsi3`, `___umodsi3`, `___umoddi3`.
  ARMv6 has no hardware integer divide; on iOS 4.2.1 (8C148) these compiler-rt helpers are exported by `libgcc_s.1.dylib` rather than `libSystem.B.dylib`.
- **`kern_sploit/libSystem.tbd`** provides `_fork`, `_waitpid`, `_kill`, `_usleep`, and `__exit` for the `/sbin/n72-picker` child launcher.

---

## 3. Asset Pipeline (`picker/gen_assets.c` → `picker/assets.h`)

`picker/assets.h` is pre-generated on macOS using native CoreText and CoreGraphics (no third-party image libraries) and committed in the repository:

```sh
make assets
# expands to:
# cc -O2 -Wall -Wextra picker/gen_assets.c \
#    -framework CoreText -framework CoreGraphics -framework CoreFoundation \
#    -o picker/gen_assets
# ./picker/gen_assets > picker/assets.h
```

### 3.1 Fonts

Rasterized from macOS `HelveticaNeue` into 64×64 8-bit grayscale `CGBitmapContext` buffers (`CGColorSpaceCreateDeviceGray()`, anti-aliasing enabled, `CGContextSetShouldSmoothFonts(ctx, false)` so masks are pure grayscale alpha without LCD subpixel fringing):

- **`font_title`:** 18 pt Medium/SemiBold, ASCII `0x20..0x7E` (95 glyphs).
- **`font_body`:** 12 pt Regular, ASCII `0x20..0x7E` (95 glyphs).

Each glyph's advance is measured with `CTLineGetTypographicBounds`, and its non-zero pixel bounding box is cropped tightly to save `.rodata` space (`w = 0, h = 0, off = 0` for space/empty glyphs while preserving `adv`).

### 3.2 Icons (40×40 8-bit Alpha Masks)

Rasterized in the same tool via anti-aliased CoreGraphics vector paths (1,600 bytes each):

- **`icon_ios[40 * 40]`:** minimalist iPod silhouette (vertical rounded rectangle `x=11, y=5, w=18, h=30, r=3.5` stroked `2.0 px`, home circle at `(20, 30)` `r=2.0`, inset screen `x=14, y=9, w=12, h=15, r=1.0` at 35% alpha) rendered white over the cobalt tile.
- **`icon_alpine[40 * 40]`:** minimalist Alpine twin-peak mountain polygon (left peak `(7, 29) → (16, 11) → (25, 29)`, right peak `(19, 29) → (26, 16) → (33, 29)`, round line joins) rendered white over the emerald tile.

### 3.3 `picker/assets.h` Data Structures

```c
struct glyph_info {
    uint16_t off;   /* byte offset into font->data */
    uint8_t  w;     /* cropped bitmap width in px */
    uint8_t  h;     /* cropped bitmap height in px */
    int8_t   xoff;  /* draw x = pen_x + xoff */
    int8_t   yoff;  /* draw y = baseline_y - yoff */
    uint8_t  adv;   /* pen_x += adv */
};

struct bitmap_font {
    uint8_t ascent;
    uint8_t line_height;
    const struct glyph_info *glyphs; /* 95 entries for ASCII 0x20..0x7E */
    const uint8_t *data;
};
```

`font_title`, `font_body`, `icon_ios`, and `icon_alpine` are emitted as `static const` data directly in `picker/assets.h` (~12 KiB total in `.rodata`).

---

## 4. Visual Layout & Software Renderer (`picker/picker.c`)

### 4.1 Palette (`0x00RRGGBB`)

| Constant | Hex | Role |
| --- | --- | --- |
| `COL_BG` | `0x11101A` | Deep midnight charcoal background |
| `COL_CARD_SEL` | `0x1D1B2D` | Selected card fill |
| `COL_CARD_IDLE` | `0x151421` | Unselected card fill |
| `COL_BORDER_IDLE` | `0x28263A` | Unselected 1 px hairline border |
| `COL_ACCENT_IOS` | `0x5898FF` | Cobalt blue border and countdown bar |
| `COL_TILE_IOS` | `0x3B7BF2` | iOS icon tile fill |
| `COL_ACCENT_LINUX` | `0x2FD396` | Emerald green border and countdown bar |
| `COL_TILE_LINUX` | `0x22B983` | Alpine icon tile fill |
| `COL_TEXT_BRIGHT` | `0xF4F6FA` | Selected title and heading |
| `COL_TEXT_SUB` | `0x9CA2B8` | Selected subtitle and status line |
| `COL_TEXT_DIM` | `0x8C91A6` | Unselected title |
| `COL_TEXT_MUTED` | `0x686D82` | Top bar, unselected subtitle, footer hint |
| `COL_BAR_TRACK` | `0x252336` | Countdown capsule track |
| `COL_WHITE` | `0xFFFFFF` | Icon emblem foreground |

### 4.2 Rasterizer & Host Preview

- **Software backbuffer:** `static uint32_t fb_back[320 * 480]` in `.bss` (0 bytes in the Mach-O file).
- **Integer-only alpha blending:** `blend_rgb()` uses pure 32-bit integer arithmetic (no floating point).
- **Anti-aliased rounded rectangles:** `draw_rrect()` fast-paths straight interior spans and applies 4×4 corner supersampling inside the four `r × r` corner squares (zero `sqrt`, zero floats) for smooth outer and inner border anti-aliasing.
- **Host preview (`-DHOST_PREVIEW`):** `make preview` compiles `picker/picker.c` on macOS without iOS framework calls, writes `preview_ios.ppm`, `preview_linux.ppm`, `preview_paused.ppm`, and `preview_commit.ppm`, and converts them to PNG with `sips`.

### 4.3 Pixel Coordinates (320×480)

| Element | Coordinates & Size | Styling |
| --- | --- | --- |
| **Background** | `(0, 0, 320, 480)` | Solid `COL_BG` |
| **Top-left label** | `"iPod touch"` at `x=24, baseline=26` | `font_body`, `COL_TEXT_MUTED` |
| **Top-right label** | `"N72AP"` right-aligned to `x=296, baseline=26` | `font_body`, `COL_TEXT_MUTED` |
| **Heading** | `"Select OS"` centered at `baseline=86` | `font_title`, `COL_TEXT_BRIGHT` |
| **Card 0 (`iOS 4.2.1`)** | `x=24, y=126, w=272, h=88, r=16` | Selected: `COL_CARD_SEL`, `2 px` `COL_ACCENT_IOS` · Idle: `COL_CARD_IDLE`, `1 px` `COL_BORDER_IDLE` |
| **Card 0 icon tile** | `x=40, y=150, w=40, h=40, r=11` | `COL_TILE_IOS` (dimmed toward `COL_CARD_IDLE` when idle) + `icon_ios` |
| **Card 0 text** | Title `"iOS 4.2.1"` at `x=96, baseline=167`<br>Subtitle `"Stock Darwin (8C148)"` at `x=96, baseline=189` | Selected: `COL_TEXT_BRIGHT` / `COL_TEXT_SUB`<br>Idle: `COL_TEXT_DIM` / `COL_TEXT_MUTED` |
| **Card 1 (`Alpine Linux`)** | `x=24, y=232, w=272, h=88, r=16` | Selected: `COL_CARD_SEL`, `2 px` `COL_ACCENT_LINUX` · Idle: `COL_CARD_IDLE`, `1 px` `COL_BORDER_IDLE` |
| **Card 1 icon tile** | `x=40, y=256, w=40, h=40, r=11` | `COL_TILE_LINUX` (dimmed when idle) + `icon_alpine` |
| **Card 1 text** | Title `"Alpine Linux"` at `x=96, baseline=273`<br>Subtitle `"Linux 6.14 - ext4 root"` at `x=96, baseline=295` | Selected: `COL_TEXT_BRIGHT` / `COL_TEXT_SUB`<br>Idle: `COL_TEXT_DIM` / `COL_TEXT_MUTED` |
| **Status line** | Centered at `baseline=376` | Active countdown: `"Booting iOS 4.2.1 in Ns"` / `"Booting Alpine Linux in Ns"`<br>Paused: `"Press Home to boot"`<br>Commit: `"Starting iOS 4.2.1..."` / `"Starting Alpine Linux..."` |
| **Countdown capsule** | `x=60, y=396, w=200, h=4, r=2` | Shown while countdown active. Track `COL_BAR_TRACK`; fill width `= (200 * rem_ms) / total_ms` in active accent |
| **Footer hint** | `"Vol +/- Move   Home Boot"` centered at `baseline=450` | `font_body`, `COL_TEXT_MUTED` (hidden on commit frame) |

---

## 5. Framebuffer Adapter (`IOMobileFramebuffer` / `CoreSurface`)

All framework paths and symbols are resolved at runtime via `dlopen`/`dlsym`:

| Framework Path | `dlsym` Symbols |
| --- | --- |
| `/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit` | `IOServiceMatching`, `IOServiceGetMatchingService`, `IOObjectRelease`, `IOServiceClose` |
| `/System/Library/PrivateFrameworks/IOMobileFramebuffer.framework/IOMobileFramebuffer` | `IOMobileFramebufferOpen`, `IOMobileFramebufferGetLayerDefaultSurface` |
| `/System/Library/PrivateFrameworks/CoreSurface.framework/CoreSurface` | `CoreSurfaceBufferLock`, `CoreSurfaceBufferUnlock`, `CoreSurfaceBufferGetBaseAddress`, `CoreSurfaceBufferGetWidth`, `CoreSurfaceBufferGetHeight`, `CoreSurfaceBufferGetBytesPerRow`, `CoreSurfaceBufferGetAllocSize`, `CoreSurfaceBufferGetPixelFormatType`, `CoreSurfaceBufferGetBytesPerElement` |

Sequence:
1. Match `AppleM2CLCD` (actual N72AP class), falling back to `AppleCLCD`.
2. `IOMobileFramebufferOpen(svc, mach_task_self_, 0, &conn)`, release `svc`, then `IOMobileFramebufferGetLayerDefaultSurface(conn, 0, &surf)`.
3. Validate geometry and pixel format before touching pixels:
   - `w == 320 && h == 480`
   - `fmt == 0x42475241` (`BGRA`, `bpe == 4`, little-endian `0xFFRRGGBB`) **or** `fmt == 0x4c353635` (`L565`, `bpe == 2`, little-endian RGB565)
   - `stride >= w * bpe`, `stride <= 65535`, and `stride <= alloc / 480`
   - Perform an initial test `lock → getBase → unlock` to verify a non-NULL base address.
   - On any failure: `fb_close()` and `_exit(0)` (fail closed to iOS).
4. Per-frame `fb_present()`: `CoreSurfaceBufferLock(surf, 3)` → row-by-row copy with format conversion → `CoreSurfaceBufferUnlock(surf)`.
5. On exit: `IOServiceClose(conn)` without calling `free()` on the surface object.

---

## 6. Button Input (`AppleM68Buttons` / `IOHIDEventSystem`)

### 6.1 Framework Symbols & Verified 8C148 ABI

| Framework Path | `dlsym` Symbols |
| --- | --- |
| `/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation` | `CFRunLoopRunInMode`, `kCFRunLoopDefaultMode`, `CFRelease` |
| `/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit` | `IOHIDEventSystemCreate`, `IOHIDEventSystemOpen`, `IOHIDEventSystemClose`, `IOHIDEventGetType`, `IOHIDEventGetIntegerValue` |

Three ABI details verified against the 8C148 `IOKit`/`CoreFoundation` binaries:
- **`kCFRunLoopDefaultMode` is a global pointer (`CFStringRef const`), not a function:** dereference `*(void **)dlsym(cf, "kCFRunLoopDefaultMode")` once before passing it to `CFRunLoopRunInMode`.
- **`IOHIDEventSystemOpen` returns `Boolean`:** nonzero (`1`) indicates success and `0` indicates failure (unlike `IOReturn` APIs where `0` is success).
- **Event callback signature returns `Boolean` (`int`):** `int cb(void *target, void *refcon, void *service, void *event)` — returning `1` consumes handled button events.

### 6.2 Device-Verified Button Tuples (`btnprobe`)

Confirmed on live N72AP (8C148) via `picker/btnprobe.c`:

| Field / Button | Constant | Verified Value |
| --- | --- | --- |
| Event type | `K_HID_EVT_KEYBOARD` | `3` |
| Usage page field | `K_HID_FIELD_USAGE_PAGE` | `0x30000` (`(3 << 16) \| 0`) |
| Usage field | `K_HID_FIELD_USAGE` | `0x30001` (`(3 << 16) \| 1`) |
| Key-down field | `K_HID_FIELD_DOWN` | `0x30002` (`(3 << 16) \| 2`) |
| Usage page | `HID_PAGE_CONSUMER` | `0x0C` (HID Consumer Page) |
| **Power** | `HID_USE_POWER` | `0x30` |
| **Home** | `HID_USE_HOME` | `0x40` |
| **Volume Up** | `HID_USE_VOL_UP` | `0xE9` |
| **Volume Down** | `HID_USE_VOL_DOWN` | `0xEA` |

`picker/btnprobe.c` (`make btnprobe`) remains available as a zero-risk diagnostic tool over live USB SSH to dump raw `(type, page, usage, down)` tuples for 15 seconds.

### 6.3 Monotonic Clock, Ring Buffer & State Machine

- **Overflow-safe clock:** `now_ms()` converts `mach_absolute_time() - g_start_ticks` using `mach_timebase_info()` with split division (`(dt / denom) * numer + ((dt % denom) * numer) / denom`) to prevent 64-bit multiplication overflow.
- **Callback-to-main ring buffer:** 16-entry `struct btn_ev { uint8_t btn; uint8_t down; uint32_t ms; }` indexed by `volatile uint32_t ring_head, ring_tail` with compiler memory barriers (`__asm__ volatile("" ::: "memory")`) between payload writes/reads and `ring_head`. The callback never draws or locks `CoreSurface`.
- **Event loop:** `CFRunLoopRunInMode(cf_mode, 0.05, 1)` (`returnAfterSourceHandled = 1`) wakes immediately on button delivery and refreshes the countdown bar at 10 Hz (every 100 ms).
- **Debounce:** 30 ms per-button edge filter on key-down (`down == 1`) events only.
- **Controls:**
  - `Vol+` / `Vol-`: toggle selection (`sel ^= 1`), cancel the auto-boot countdown (`timer_active = 0`), refresh the 60 s idle safety timer, and redraw.
  - `Home` / `Power`: commit current selection (`0` = iOS 4.2.1, `1` = Alpine Linux), draw the `"Starting ..."` commit frame, close framebuffer + HID, and `_exit(sel)` (or print the result and `_exit(0)` under `--dry-run`).
- **Escape hatch:** a `Vol-` press delivered within the first 250 ms immediately commits `0` (iOS 4.2.1), even if `boot.cfg` selects Linux.
- **Fail-closed HID init:** if `hid_init()` fails, the picker draws the iOS commit frame, pauses 1 s, and exits `0` (iOS 4.2.1).
- **Idle safety cap:** once the countdown is cancelled (or when `timeout=0`), an unanswered screen commits `0` (iOS 4.2.1) after 60 s.

### 6.4 Configuration File (`/kloader/boot.cfg`)

Read-only at boot (≤ 512 bytes); `#` comments, blank lines, and surrounding whitespace are ignored:

```text
# N72 OS Picker settings
default=ios       # ios (0, default) or linux (1)
timeout=5         # 0..30 seconds (clamped; default 5; 0 disables auto-boot countdown)
```

---

## 7. PID-1 Integration (`kern_sploit/kern_sploit.c`)

At boot:

1. **Fast image pre-check (`check_linux_images()`):** runs *before* `fork()` so the iOS path neither reads the ~6.5 MiB FIT image from NAND nor COW-shares it across `fork()`. Checks the first 4 bytes of `u-boot.bin` (`(word & 0xFF000000) == 0xEA000000`) and the first 8 bytes of `fitImage` (`0xD00DFEED` + `0x100 <= totalsize <= FIT_CAP`) across `/kloader` and `/usr/lib/n72boot`. If either is missing or invalid, the picker is skipped and stock iOS boots directly.
2. **Isolated child (`run_picker()`):** `fork()` + `execve("/sbin/n72-picker", ...)` (child calls `_exit(0)` on `execve` failure so it never returns into PID-1 code). PID 1 polls `waitpid(pid, &st, WNOHANG)` every 100 ms up to a **65 s hard watchdog** (5 s countdown + 60 s interactive idle cap). Only a clean exit with `WEXITSTATUS(st) == 1` returns `1` (Linux); any error, signal, `waitpid < 0`, or watchdog expiry (`SIGKILL` + reap) returns `0` (iOS).
3. **Full validation & handoff:** `prepare_linux()` runs only after `run_picker()` returns `1`.
4. **Direct stock launchd handoff:** on the iOS path, `boot_stock_relaxed()` execs `/sbin/punchd.real` directly so there is no extra splash delay.
5. **Disarm fix (`disarm_request()`):** re-attaches `/dev/vn0` before issuing the mode-2 disarm `mount` and tears it back down afterwards, since `teardown_crafted_volume()` detached `vn0` prior to `reboot(2)`.

---

## 8. iOS Settings PreferenceBundle (`prefs/N72Boot.bundle`)

Provides an **OS Picker** entry in iOS 4.2.1 **Settings** (via PreferenceLoader) to change `default` (`iOS 4.2.1` / `Alpine Linux`) and `timeout` (`0`, `3`, `5`, `10`, `15`, `30` s) without SSH.

### 8.1 Architecture (`prefs/N72Boot.c`)

- Compiled with `-fPIC` and linked as `MH_DYLIB` (`-dylib`) against `prefs/libSystem.tbd` and `prefs/libobjc.tbd` (no Foundation/UIKit/Preferences `.tbd` or SDK headers needed).
- A `__attribute__((constructor))` initializer dynamically registers `N72BootListController : PSListController` via `objc_allocateClassPair` / `class_addMethod` / `objc_registerClassPair` and binds:
  - `-(NSBundle *)bundle`: explicitly returns `[NSBundle bundleWithPath:@"/Library/PreferenceBundles/N72Boot.bundle"]`. **Why this is required:** classes created with `objc_allocateClassPair` live on the heap rather than inside a Mach-O `__DATA,__objc_classlist` section, so `[NSBundle bundleForClass:]` (`dladdr`) resolves to `Preferences.app`'s main bundle and fails to locate `N72Boot.plist`, resulting in an empty Settings page.
  - `-(id)specifiers`: lazily loads `N72Boot.plist` via `loadSpecifiersFromPlistName:target:`, retains the array (iOS 4.2.1 uses Manual Retain-Release, and `PSListController -dealloc` releases `_specifiers`), and stores it in `_specifiers`.
  - `-(id)getBootValue:` / `readPreferenceValue:` and `-(void)setBootValue:specifier:` / `setPreferenceValue:specifier:`: parse and rewrite `/kloader/boot.cfg` using the same line parser as `picker.c`, followed by `fsync(fd)`.

### 8.2 Bundle Files & Permissions

| On-Device Path | Source | Owner / Mode | Purpose |
| --- | --- | --- | --- |
| `/Library/PreferenceBundles/N72Boot.bundle/N72Boot` | `prefs/N72Boot` | `root:wheel` `0755` | `MH_DYLIB` principal class binary |
| `/Library/PreferenceBundles/N72Boot.bundle/Info.plist` | `prefs/Info.plist` | `root:wheel` `0644` | `CFBundleExecutable=N72Boot`, `NSPrincipalClass=N72BootListController` |
| `/Library/PreferenceBundles/N72Boot.bundle/N72Boot.plist` | `prefs/N72Boot.plist` | `root:wheel` `0644` | `PSListController` specifiers (`Default OS`, `Timeout`) |
| `/Library/PreferenceBundles/N72Boot.bundle/N72Boot.png` | `prefs/N72Boot.png` | `root:wheel` `0644` | 29×29 Settings icon (generated by `prefs/gen_icon.c`) |
| `/Library/PreferenceLoader/Preferences/N72Boot.plist` | `prefs/entry.plist` | `root:wheel` `0644` | PreferenceLoader entry (`label = OS Picker`) |
| `/Library/PreferenceLoader/Preferences/N72Boot.png` | `prefs/N72Boot.png` | `root:wheel` `0644` | Icon shown in the top-level Settings list |
| `/kloader/boot.cfg` | pre-created | `mobile:admin` `0644` | Shared config file; `Preferences.app` runs as `mobile`, while `/kloader/` remains `root:admin` `0755` so `mobile` can update `boot.cfg` in place without write permission on `/kloader/u-boot.bin` or `/kloader/fitImage` |

---

## 9. Cold-Boot Verification Matrix

| Case | Action | Expected Result |
| --- | --- | --- |
| **Default timeout** | Power on, touch nothing | Picker counts down (`5s → 1s`), shows `"Starting iOS 4.2.1..."`, boots directly into iOS 4.2.1 with working display and buttons |
| **Select Alpine Linux** | Press `Vol-` / `Vol+`, then `Home` (or `Power`) | Highlights Alpine Linux, pauses countdown, shows `"Starting Alpine Linux..."` → U-Boot → Alpine Linux |
| **Escape hatch** | Hold `Vol-` while powering on | Immediately skips countdown and boots iOS 4.2.1 |
| **Settings persistence** | Change **Default OS** / **Timeout** in **Settings → OS Picker** and reboot | `/kloader/boot.cfg` updates on disk and the next boot reflects the new default and countdown |
| **Fail-safe fallback** | Rename `/sbin/n72-picker` → `/sbin/n72-picker.off` and reboot | PID 1 catches `execve` failure and boots stock iOS 4.2.1 cleanly |
