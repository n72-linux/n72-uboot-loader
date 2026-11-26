#!/usr/bin/env python3
"""pad_eof.py <mach-o> — pad the file with zeros so every segment's
fileoff+filesize stays within EOF (dyld 4.2.1 precedent: both on-device
binaries had all file ranges inside EOF, so we normalize to that shape
instead of relying on mmap zero-fill past EOF).

Must run AFTER `ldid -S`: ldid rewrites the file to its computed length
and truncates anything already appended. The appended bytes sit outside
the signed CodeDirectory range, which is acceptable for this chain.
Prints what it did; exits 0 either way."""
import struct
import sys


def main():
    path = sys.argv[1]
    with open(path, 'rb') as f:
        d = f.read()
    i = d.find(bytes.fromhex('cefaedfe'))
    if i < 0:
        print(f"{path}: not a 32-bit Mach-O, skipped")
        return
    ncmds, = struct.unpack_from('<I', d, i + 16)
    off = i + 28
    end = len(d)
    worst = None
    for _ in range(ncmds):
        cmd, size = struct.unpack_from('<II', d, off)
        if cmd == 0x1:  # LC_SEGMENT
            seg, vm, vs, fo, fs = struct.unpack_from('<16s4I', d, off + 8)
            seg = seg.rstrip(b'\0').decode()
            if fo + fs > end:
                end = fo + fs
                worst = seg
        off += size
    if worst is None:
        print(f"{path}: all segment file ranges within EOF, no padding")
        return
    added = end - len(d)
    with open(path, 'ab') as f:
        f.write(b'\0' * added)
    print(f"{path}: padded {worst} file range past EOF "
          f"(+{added} zeros) -> file now 0x{end:x}")


if __name__ == '__main__':
    main()
