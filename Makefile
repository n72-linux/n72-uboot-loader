# n72-uboot-loader — build the kern_sploit exploit chain (iOS -> U-Boot handoff),
# the boot-time interactive OS picker (/sbin/n72-picker), and the iOS Settings
# PreferenceBundle (prefs/N72Boot.bundle).
#
# kern_sploit keeps a fixed layout: the HFS-overflow entry must land
# at VM 0x10001, so the wrapper sits at exactly 0x10000 (see start.s and
# docs/ARCHITECTURE.md §"Fixed-address contract"). The picker is an ordinary
# freestanding armv6 userland binary spawned by PID 1 via fork()+execve().

DOCKER = docker run --rm -v "$(CURDIR)":/t ios-armv6-tc

# Build flags (passed via MARKFLAGS): Linux + interactive picker is the
# default build (`make all` / `make kern_sploit.bin`). Pass `-DDEBUG=1` to
# compile kernel-log breadcrumbs (IOLog calls + strings) back into payload.S
# for diagnostics — default release builds omit them:
#
#   make all
MARKFLAGS ?=

.PHONY: all kern_sploit picker btnprobe prefs icon mkimg assets preview clean

all: kern_sploit.bin picker.bin prefs mkimg
kern_sploit: kern_sploit.bin
picker: picker.bin

# ============ kern_sploit ============
kern_sploit/start.o: kern_sploit/start.s
	$(DOCKER) sh -c 'cd /t && clang -target armv6-apple-ios4.2 -c kern_sploit/start.s -o kern_sploit/start.o'

kern_sploit/payload.o: kern_sploit/payload.S kern_sploit/sb_hook.S
	$(DOCKER) sh -c 'cd /t && clang -target armv6-apple-ios4.2 $(MARKFLAGS) -c -x assembler-with-cpp -Ikern_sploit kern_sploit/payload.S -o kern_sploit/payload.o'

kern_sploit/kern_sploit.o: kern_sploit/kern_sploit.c
	$(DOCKER) sh -c 'cd /t && clang -target armv6-apple-ios4.2 -O1 -fno-stack-protector $(MARKFLAGS) -c kern_sploit/kern_sploit.c -o kern_sploit/kern_sploit.o'

# Fixed layout law (ld64-957.1):
# -segaddr __TEXT 0xc000 -> TEXT vm 0xc000..0x14000, header at file 0,
# __text at 0x10000 (one 0x4000 header page after the segment base), so
# _payload sits at 0x10002 with NO in-section padding. Using the linker's
# NATIVE 0x4000 page size for both -seg_page_size and -sectalign is what
# keeps the segment FILE ranges non-overlapping. An -image_base 0x8000 +
# -seg_page_size 0x1000 recipe instead produces __TEXT file ranges that
# overlap __DATA/__LINKEDIT (a malformed Mach-O that fails exec and panics
# the device). The binary is signed with ldid -S. pad_eof.py normalizes
# segment file ranges within EOF (currently a no-op).
kern_sploit.bin: kern_sploit/start.o kern_sploit/payload.o kern_sploit/kern_sploit.o kern_sploit/libSystem.tbd pad_eof.py verify_bin.py
	$(DOCKER) sh -c 'cd /t && arm-apple-darwin11-ld -arch armv6 -ios_version_min 4.2 -no_pie -e start \
		-segaddr __TEXT 0xc000 -seg_page_size __TEXT 0x4000 -sectalign __TEXT __text 0x4000 \
		-no_order_inits \
		-o kern_sploit.bin \
		kern_sploit/start.o kern_sploit/payload.o kern_sploit/kern_sploit.o kern_sploit/libSystem.tbd \
		&& ldid -S kern_sploit.bin \
		&& python3 pad_eof.py kern_sploit.bin' && python3 verify_bin.py kern_sploit.bin $(MARKFLAGS)

# ============ picker ============
# assets.h is generated on the macOS host with CoreText/CoreGraphics (no
# Pillow/PIL) and committed; `make assets` regenerates it.
assets: picker/gen_assets
	./picker/gen_assets > picker/assets.h

picker/gen_assets: picker/gen_assets.c
	cc -O2 -Wall -Wextra picker/gen_assets.c \
		-framework CoreText -framework CoreGraphics -framework CoreFoundation \
		-o picker/gen_assets

preview: picker/picker.c picker/assets.h
	cc -O2 -Wall -Wextra -DHOST_PREVIEW picker/picker.c -o picker/picker_preview
	./picker/picker_preview
	for f in picker/preview_*.ppm; do sips -s format png "$$f" --out "$${f%.ppm}.png" >/dev/null; done

picker/start.o: picker/start.s
	$(DOCKER) sh -c 'cd /t && clang -target armv6-apple-ios4.2 -c picker/start.s -o picker/start.o'

picker/picker.o: picker/picker.c picker/assets.h
	$(DOCKER) sh -c 'cd /t && clang -target armv6-apple-ios4.2 -O1 -fno-stack-protector -c picker/picker.c -o picker/picker.o'

picker.bin: picker/start.o picker/picker.o picker/libSystem.tbd picker/libgcc_s.tbd pad_eof.py verify_bin.py
	$(DOCKER) sh -c 'cd /t && arm-apple-darwin11-ld -arch armv6 -ios_version_min 4.2 \
		-no_pie -e start -o picker.bin \
		picker/start.o picker/picker.o picker/libSystem.tbd picker/libgcc_s.tbd \
		&& ldid -S picker.bin \
		&& python3 pad_eof.py picker.bin' && python3 verify_bin.py picker.bin

picker/btnprobe.o: picker/btnprobe.c
	$(DOCKER) sh -c 'cd /t && clang -target armv6-apple-ios4.2 -O1 -fno-stack-protector -c picker/btnprobe.c -o picker/btnprobe.o'

btnprobe: picker/start.o picker/btnprobe.o picker/libSystem.tbd
	$(DOCKER) sh -c 'cd /t && arm-apple-darwin11-ld -arch armv6 -ios_version_min 4.2 \
		-no_pie -e start -o picker/btnprobe.bin \
		picker/start.o picker/btnprobe.o picker/libSystem.tbd \
		&& ldid -S picker/btnprobe.bin'

# ============ prefs (iOS Settings PreferenceBundle) ============
# prefs/N72Boot.png is generated on macOS with CoreGraphics/ImageIO and
# committed; `make icon` regenerates it.
icon: prefs/gen_icon
	./prefs/gen_icon prefs/N72Boot.png 29

prefs/gen_icon: prefs/gen_icon.c
	cc -O2 -Wall -Wextra prefs/gen_icon.c \
		-framework CoreGraphics -framework ImageIO -framework CoreFoundation \
		-o prefs/gen_icon

prefs/N72Boot.o: prefs/N72Boot.c
	$(DOCKER) sh -c 'cd /t && clang -target armv6-apple-ios4.2 -O1 -fPIC -fno-stack-protector -c prefs/N72Boot.c -o prefs/N72Boot.o'

prefs/N72Boot: prefs/N72Boot.o prefs/libSystem.tbd prefs/libobjc.tbd
	$(DOCKER) sh -c 'cd /t && arm-apple-darwin11-ld -arch armv6 -ios_version_min 4.2 \
		-dylib -o prefs/N72Boot \
		prefs/N72Boot.o prefs/libSystem.tbd prefs/libobjc.tbd \
		&& ldid -S prefs/N72Boot'

prefs: prefs/N72Boot prefs/N72Boot.png prefs/Info.plist prefs/N72Boot.plist prefs/entry.plist
	rm -rf prefs/N72Boot.bundle
	mkdir -p prefs/N72Boot.bundle
	cp prefs/N72Boot prefs/N72Boot.bundle/N72Boot
	chmod 755 prefs/N72Boot.bundle/N72Boot
	cp prefs/Info.plist prefs/N72Boot.plist prefs/N72Boot.png prefs/N72Boot.bundle/

# ============ mkimg (iOS preallocator for /private/var/linux.img) ============
mkimg/start.o: mkimg/start.s
	$(DOCKER) sh -c 'cd /t && clang -target armv6-apple-ios4.2 -c mkimg/start.s -o mkimg/start.o'

mkimg/n72-mkimg.o: mkimg/n72-mkimg.c
	$(DOCKER) sh -c 'cd /t && clang -target armv6-apple-ios4.2 -O2 -fno-builtin -fno-stack-protector -c mkimg/n72-mkimg.c -o mkimg/n72-mkimg.o'

mkimg: n72-mkimg
n72-mkimg: mkimg/start.o mkimg/n72-mkimg.o mkimg/libSystem.tbd pad_eof.py
	$(DOCKER) sh -c 'cd /t && arm-apple-darwin11-ld -arch armv6 -ios_version_min 4.2 \
		-no_pie -e start -o n72-mkimg \
		mkimg/start.o mkimg/n72-mkimg.o mkimg/libSystem.tbd \
		&& ldid -S n72-mkimg \
		&& python3 pad_eof.py n72-mkimg'

clean:
	rm -f kern_sploit/*.o kern_sploit.bin
	rm -f picker/*.o picker.bin picker/btnprobe.bin
	rm -f picker/gen_assets picker/picker_preview
	rm -f picker/preview_*.ppm picker/preview_*.png
	rm -f mkimg/*.o n72-mkimg
	rm -rf prefs/*.o prefs/N72Boot prefs/gen_icon prefs/N72Boot.bundle
