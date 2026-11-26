# Deploy & Switching Boot Targets

You can deploy either over **live iOS USB SSH** (fastest when iOS 4.2.1 is
already booted) or over the **DFU SSH ramdisk** (`Legacy-iOS-Kit`
`restore.sh --sshrd`, required for initial bring-up or recovery if iOS will not
boot).

Because iOS 4.2.1's `sshd` uses legacy algorithms, SSH/SCP commands require:

```sh
SSH_OPTS=(
  -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
  -o HostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa
  -o KexAlgorithms=+diffie-hellman-group1-sha1,diffie-hellman-group14-sha1
)
```

---

## Option A — Deploy over live iOS USB SSH

Start `iproxy` to forward device port 22 to localhost port 2222:

```sh
iproxy 2222 22 &
```

### 1. Stage and verify `picker.bin` first

Deploy `/sbin/n72-picker` **before** (or alongside) a picker-enabled
`kern_sploit`. Always stage to a `.new` file, set permissions, then rename
atomically:

```sh
ssh "${SSH_OPTS[@]}" -p 2222 root@127.0.0.1 \
  'cat > /sbin/n72-picker.new && chmod 755 /sbin/n72-picker.new && mv /sbin/n72-picker.new /sbin/n72-picker' \
  < picker.bin
```

Test the picker safely on live iOS before rebooting (`--dry-run` renders the
menu, tests Vol +/- and Home/Power, prints the choice, and always exits `0`
without touching boot state):

```sh
ssh "${SSH_OPTS[@]}" -p 2222 root@127.0.0.1 '/sbin/n72-picker --dry-run; echo EXIT=$?'
```

If `--dry-run` reports no button events, run `make btnprobe`, copy
`picker/btnprobe.bin` to `/tmp/btnprobe`, and verify raw
`(type, page, usage, down)` tuples (see [`docs/PICKER.md`](PICKER.md) §6.2).

### 2. Deploy `kern_sploit.bin`

Back up the existing `/usr/lib/kern_sploit` first, then install atomically and
compare hashes on the host:

```sh
ssh "${SSH_OPTS[@]}" -p 2222 root@127.0.0.1 \
  'cp -p /usr/lib/kern_sploit /usr/lib/kern_sploit.bak && cat > /usr/lib/kern_sploit.new && chmod 755 /usr/lib/kern_sploit.new && mv /usr/lib/kern_sploit.new /usr/lib/kern_sploit' \
  < kern_sploit.bin

# pull back and verify MD5 on the host:
ssh "${SSH_OPTS[@]}" -p 2222 root@127.0.0.1 'cat /usr/lib/kern_sploit' > /tmp/ks-back.bin
ssh "${SSH_OPTS[@]}" -p 2222 root@127.0.0.1 'cat /sbin/n72-picker' > /tmp/pk-back.bin
md5 -q /tmp/ks-back.bin kern_sploit.bin /tmp/pk-back.bin picker.bin
```

Expected device-verified MD5s (baseline):
- `kern_sploit.bin`: `7d4967195947f83c4f06851c3cc0344d`
- `picker.bin`: `5084121707f31afde88b877347826a74`
- `prefs/N72Boot.bundle/N72Boot`: `a9b049a57a04190ac9a4f9fcd13586c6`

### 3. Deploy the **OS Picker** Settings PreferenceBundle (`prefs/`)

Requires PreferenceLoader installed on iOS 4.2.1. `Preferences.app` runs as user
`mobile`, so `/kloader/boot.cfg` is pre-created owned by `mobile:admin` (`0644`)
while `/kloader/` remains `root:admin` (`0755`) — `mobile` can edit `boot.cfg`
in place without write access to `/kloader/u-boot.bin` or `/kloader/fitImage`:

```sh
ssh "${SSH_OPTS[@]}" -p 2222 root@127.0.0.1 \
  'mkdir -p /Library/PreferenceBundles/N72Boot.bundle /Library/PreferenceLoader/Preferences'

scp "${SSH_OPTS[@]}" -P 2222 \
  prefs/N72Boot.bundle/N72Boot \
  prefs/N72Boot.bundle/Info.plist \
  prefs/N72Boot.bundle/N72Boot.plist \
  prefs/N72Boot.bundle/N72Boot.png \
  root@127.0.0.1:/Library/PreferenceBundles/N72Boot.bundle/

scp "${SSH_OPTS[@]}" -P 2222 prefs/entry.plist \
  root@127.0.0.1:/Library/PreferenceLoader/Preferences/N72Boot.plist
scp "${SSH_OPTS[@]}" -P 2222 prefs/N72Boot.png \
  root@127.0.0.1:/Library/PreferenceLoader/Preferences/N72Boot.png

ssh "${SSH_OPTS[@]}" -p 2222 root@127.0.0.1 '
  chmod 755 /Library/PreferenceBundles/N72Boot.bundle /Library/PreferenceBundles/N72Boot.bundle/N72Boot
  chmod 644 /Library/PreferenceBundles/N72Boot.bundle/*.plist /Library/PreferenceBundles/N72Boot.bundle/*.png \
            /Library/PreferenceLoader/Preferences/N72Boot.plist /Library/PreferenceLoader/Preferences/N72Boot.png
  if [ ! -f /kloader/boot.cfg ]; then
    printf "# N72 OS Picker settings\ndefault=ios\ntimeout=5\n" > /kloader/boot.cfg
  fi
  chown mobile:admin /kloader/boot.cfg
  chmod 644 /kloader/boot.cfg
'
```

Close and reopen **Settings** — **OS Picker** appears in the Settings list.

### 4. Reboot

```sh
ssh "${SSH_OPTS[@]}" -p 2222 root@127.0.0.1 'sync && reboot'
```

---

## Option B — Deploy / Recover via DFU SSH Ramdisk

Use this path for initial deployment or hard recovery when iOS cannot boot.

### 1. Enter DFU

Hold **Power + Home** ~10 s until the device resets, then release Power while
keeping Home held until `irecovery` reports DFU mode:

```sh
cd <Legacy-iOS-Kit directory>
bin/macos/irecovery -q | grep MODE      # expect: MODE: DFU
```

### 2. Boot the SSH ramdisk and mount the system volume

```sh
./restore.sh --sshrd
```

Wait ~80 s. `restore.sh` forwards ramdisk SSH on **`127.0.0.1:6414`** (user
`root`, password `alpine`; check `restore.sh` if your version uses another
port). Verify the ramdisk and mount `/dev/disk0s1` at `/mnt1`:

```sh
SSHPASS=alpine bin/macos/sshpass -e ssh "${SSH_OPTS[@]}" -p 6414 \
  -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1 \
  root@127.0.0.1 'mount_hfs /dev/disk0s1 /mnt1 && ls /mnt1/usr/lib/kern_sploit'
```

`/mnt1/usr/lib/kern_sploit` is the loader, `/mnt1/sbin/n72-picker` is the
picker, and `/mnt1/kloader/` holds `u-boot.bin`, `fitImage`, and `boot.cfg`.

### 3. Copy and verify binaries

```sh
SSHPASS=alpine bin/macos/sshpass -e scp "${SSH_OPTS[@]}" -P 6414 \
  picker.bin root@127.0.0.1:/mnt1/sbin/n72-picker.new
SSHPASS=alpine bin/macos/sshpass -e scp "${SSH_OPTS[@]}" -P 6414 \
  kern_sploit.bin root@127.0.0.1:/mnt1/usr/lib/kern_sploit.new

SSHPASS=alpine bin/macos/sshpass -e ssh "${SSH_OPTS[@]}" -p 6414 root@127.0.0.1 '
  chmod 755 /mnt1/sbin/n72-picker.new /mnt1/usr/lib/kern_sploit.new &&
  mv /mnt1/sbin/n72-picker.new /mnt1/sbin/n72-picker &&
  mv /mnt1/usr/lib/kern_sploit.new /mnt1/usr/lib/kern_sploit'
```

The ramdisk has **no `md5`/`md5sum`**, so verify by pulling both files back and
comparing on the host:

```sh
SSHPASS=alpine bin/macos/sshpass -e scp "${SSH_OPTS[@]}" -P 6414 \
  root@127.0.0.1:/mnt1/usr/lib/kern_sploit /tmp/ks-back.bin
SSHPASS=alpine bin/macos/sshpass -e scp "${SSH_OPTS[@]}" -P 6414 \
  root@127.0.0.1:/mnt1/sbin/n72-picker /tmp/pk-back.bin
md5 -q /tmp/ks-back.bin kern_sploit.bin /tmp/pk-back.bin picker.bin
ls -l /tmp/pk-back.bin                 # must be < 131072 bytes (0x20000 cap)
```

### 4. Unmount and reboot

```sh
SSHPASS=alpine bin/macos/sshpass -e ssh "${SSH_OPTS[@]}" -p 6414 \
  root@127.0.0.1 'mount -u /mnt1; reboot_bak'   # `reboot` is renamed in the ramdisk
```

---

## Switching Boot Targets & Rollback

### Interactive picker (default)

- At every boot (when both `/kloader/u-boot.bin` and `/kloader/fitImage` look
  valid), `/sbin/n72-picker` shows the menu: `Vol +/-` toggles, `Home`/`Power`
  commits, holding `Vol-` during startup immediately forces iOS 4.2.1.
- Configure the default entry and countdown via **Settings → OS Picker** on iOS
  or by editing `/kloader/boot.cfg` (≤ 512 bytes, read-only at boot):

```text
# comments and blank lines are ignored
default=ios          # or: default=linux
timeout=5            # 0..30, clamped; 0 disables the auto-boot countdown
```

To skip Linux cleanly on live iOS, rename both images away in `/kloader/`:

```sh
# on mounted /mnt1 (DFU ramdisk) or directly on live iOS:
mv /mnt1/kloader/u-boot.bin /mnt1/kloader/u-boot.bin.disabled
mv /mnt1/kloader/fitImage   /mnt1/kloader/fitImage.disabled
```

Rename them back to re-enable Linux. The legacy `/kloader/GO` marker is **not**
consulted.

### Hard rollback (via DFU SSH ramdisk)

To bypass the picker and boot stock iOS 4.2.1 unconditionally, rename or remove
`/mnt1/sbin/n72-picker` (or disable the images in `/mnt1/kloader/`):

```sh
SSHPASS=alpine bin/macos/sshpass -e ssh "${SSH_OPTS[@]}" -p 6414 root@127.0.0.1 '
  mount_hfs /dev/disk0s1 /mnt1 &&
  mv /mnt1/sbin/n72-picker /mnt1/sbin/n72-picker.off &&
  mount -u /mnt1; reboot_bak'
```

PID 1 treats a missing picker as "boot iOS": `execve` fails in the child,
`_exit(0)` makes `run_picker()` return `0`, and PID 1 execs `/sbin/punchd.real`
directly.

## Notes

- DRAM contents do **not** survive a DFU reset (the bootrom does not refresh
  SDRAM in DFU, and iBSS re-initializes it), so debug breadcrumbs cannot rely
  on surviving recovery.
- A bad `u-boot.bin` (wrong first ARM branch word, `bootcmd=dfu` present, or
  missing untethered `bootm 0x09000000`) falls back to iOS rather than hanging.
