#!/usr/bin/env python3
"""verify_bin.py — post-build assertions for the armv6 images.

kern_sploit.bin: the fixed-address contract must hold exactly
  - entry (LC_UNIXTHREAD pc) == `start` symbol address
  - 0x10000 prefix bytes `e1 a0`, `_payload` symbol at 0x10002
  - wrapper bytes at 0x10002..0x10016 match the expected sequence
  - _real_payload at 0x10038 with ARM `push {r4-r8,lr}`
  - every segment file range within EOF
  - clean-room _sb_hook (_sb_hook_end - _sb_hook <= 0x1000, sentinel 0xBEEFFACE)
  - the five verified patch-table entries present as literal words
  - _bootreq symbol present
  - reboot trampoline: word0 == cpsid ifa, size in (0, 0x300), the
    U-Boot-entry / SCTLR-mask (0xEF3FC7FA) literals present
  - no "windows forced" breadcrumb (nothing is forced)
  - release build (no -DDEBUG among the arguments — the Makefile forwards
    its MARKFLAGS): no IOLog address in __TEXT (no call compiled in) and no
    payload breadcrumb string
picker.bin:
  - entry == `start` symbol address
  - every segment file range within EOF (disjoint)
  - no `_task_for_pid` / `_vm_write` references (the picker never needs
    kernel memory access)

Exits nonzero on any violation."""
import struct
import sys

CONTRACT = {
    'kern_sploit.bin': {
        'prefix_off': 0x4000,          # file offset of VM 0x10000
                                        # (__TEXT vm 0xc000, header at file 0)
        'prefix': bytes.fromhex('e1a000f01ae81020000239b01cbc'
                                '90469a46a346f0bde1a0'),
        'payload_vm': 0x10002,
        'real_payload_vm': 0x10038,
    },
}

WRAPPER = (b'\x00\xf0\x1a\xe8'      # blx _real_payload
           b'\x10\x20\x00\x02'      # movs r0,#16; lsls r0,#8
           b'\x39\xb0\x1c\xbc'      # add sp,#228; pop {r2,r3,r4}
           b'\x90\x46\x9a\x46\xa3\x46'  # mov r8/r10/r11
           b'\xf0\xbd')             # pop {r4-r7,pc}

WTABLE = [
    (0x803B508C, 0xE3A04000, 0xE3A04001),
    (0x801DC5D0, 0xD00B2800, 0x47702001),
    (0x80183E08, 0xD10B2C00, 0xE00B2C00),
    (0x8024CAC4, 0x00000000, 0x00000001),
    (0x80267038, 0x00000001, 0x00000000),
]

TR_CPSID  = 0xF10C01C0              # cpsid ifa (trampoline word0)
TR_UBOOT  = 0x0B000000              # U-Boot entry (literal or MOV imm)
TR_UBOOT_MOV = 0xE3A0440B           # mov r4,#0x0B000000
HALT_PTR_VA = 0x80266500            # PE_halt_restart (arm-path hook target)
ALIAS_VA    = 0x88000000            # claimed TTBR1 fault-slot alias (L1[0x880])
ALIAS_SECT  = 0x0000040E            # descriptor: section AP=01 C=B=1 XN=0
IOLOG       = 0x801A6BE9            # Thumb _IOLog (payload breadcrumbs)
BREADCRUMBS = (b'n72: rq mode=',    # payload-only kernel-log strings
                b'n72: tramp_va=')


def segments(d):
    i = d.find(bytes.fromhex('cefaedfe'))
    if i < 0:
        raise SystemExit('not a 32-bit Mach-O')
    ncmds, = struct.unpack_from('<I', d, i + 16)
    off = i + 28
    segs, pc, syms = [], None, {}
    for _ in range(ncmds):
        cmd, size = struct.unpack_from('<II', d, off)
        if cmd == 0x1:
            seg, vm, vs, fo, fs = struct.unpack_from('<16s4I', d, off + 8)
            segs.append((seg.rstrip(b'\0').decode(), vm, vs, fo, fs))
        elif cmd == 0x5:
            regs = struct.unpack_from('<17I', d, off + 16)
            pc = regs[15]
        elif cmd == 0x2:
            symoff, nsyms, stroff, strsize = struct.unpack_from('<4I', d, off + 8)
            strs = d[stroff:stroff + strsize]
            for k in range(nsyms):
                n_strx, n_type, n_sect, n_desc, n_value = \
                    struct.unpack_from('<IBBHI', d, symoff + k * 12)
                if n_type & 0x0e:
                    end = strs.index(b'\0', n_strx)
                    syms[strs[n_strx:end].decode()] = n_value
        off += size
    return segs, pc, syms


def w(d, off):
    return struct.unpack_from('<I', d, off)[0]


def vm2file(text, vm):
    return vm - text[1] + text[3]


def check(path, debug=False):
    d = open(path, 'rb').read()
    segs, pc, syms = segments(d)
    fail = []
    text = next((s for s in segs if s[0] == '__TEXT'), None)
    for name, vm, vs, fo, fs in segs:
        if fo + fs > len(d):
            fail.append(f'segment {name} file range past EOF')
    # segment file ranges must be disjoint (a malformed overlap made the
    # crafted launchd's exec fail and panicked the device — regression guard)
    backed = sorted((s for s in segs if s[4] > 0), key=lambda s: s[3])
    for a, b in zip(backed, backed[1:]):
        if a[3] + a[4] > b[3]:
            fail.append(f'segment file ranges overlap: {a[0]} '
                        f'[{a[3]:#x},{a[3] + a[4]:#x}) vs {b[0]} '
                        f'[{b[3]:#x},{b[3] + b[4]:#x})')
    if 'start' not in syms:
        fail.append('no `start` symbol')
    elif pc != syms['start']:
        fail.append(f'entry pc 0x{pc:x} != start 0x{syms["start"]:x}')
    c = CONTRACT.get(path.rsplit('/', 1)[-1])   # key on basename
    if path.rsplit('/', 1)[-1] == 'picker.bin':
        # hard constraint: the picker is pure userland, no kernel task port
        for bad in (b'_task_for_pid', b'_vm_write'):
            if bad in d:
                fail.append(f'forbidden import {bad.decode()} in picker.bin')
    if not text:
        fail.append('no __TEXT segment')
    elif c:
        if d[c['prefix_off']:c['prefix_off'] + len(c['prefix'])] != c['prefix']:
            fail.append('prefix/wrapper bytes wrong at VM 0x10000')
        if syms.get('_payload') != c['payload_vm']:
            fail.append(f'_payload at 0x{syms.get("_payload", 0):x}, '
                        f'expected 0x{c["payload_vm"]:x}')
        if syms.get('_real_payload') != c['real_payload_vm']:
            fail.append(f'_real_payload at 0x{syms.get("_real_payload", 0):x}, '
                        f'expected 0x{c["real_payload_vm"]:x}')
        else:
            # ARM prologue of the body: push {r4-r8,lr}
            fo_rp = c['real_payload_vm'] - text[1] + text[3]
            if d[fo_rp:fo_rp + 4] != bytes.fromhex('f0412de9'):
                fail.append(f'_real_payload prologue wrong at '
                            f'file 0x{fo_rp:x} (expected f0 41 2d e9)')
        # clean-room sandbox hook integrity (required for this image)
        if '_sb_hook' not in syms or '_sb_hook_end' not in syms:
            fail.append('missing _sb_hook/_sb_hook_end symbols')
        else:
            sh0 = vm2file(text, syms['_sb_hook'])
            sh1 = vm2file(text, syms['_sb_hook_end'])
            sh_sz = sh1 - sh0
            if sh_sz <= 0 or sh_sz > 0x1000:
                fail.append(f'_sb_hook size 0x{sh_sz:x} not in (0,0x1000]')
            sh_bytes = d[sh0:sh1]
            if struct.pack('<I', 0xBEEFFACE) not in sh_bytes:
                fail.append('_sb_hook sentinel 0xBEEFFACE missing')
            if struct.pack('<I', 0x80087F53) not in sh_bytes:
                fail.append('_sb_hook vn_getpath 0x80087F53 missing')
            if b'/private/var/mobile/Library/Preferences/com.apple' not in sh_bytes:
                fail.append('_sb_hook path strings missing')
        # bootreq symbol
        if '_bootreq' not in syms:
            fail.append('no _bootreq symbol')
        # reboot trampoline
        if '_reboot_tramp' not in syms or '_reboot_tramp_end' not in syms:
            fail.append('missing _reboot_tramp symbols')
        else:
            t0 = vm2file(text, syms['_reboot_tramp'])
            t1 = vm2file(text, syms['_reboot_tramp_end'])
            size = t1 - t0
            if size <= 0 or size >= 0x300:
                fail.append(f'reboot trampoline size 0x{size:x} not in (0,0x300)')
            if w(d, t0) != TR_CPSID:
                fail.append(f'trampoline word0 {w(d, t0):#x} != cpsid ifa')
            blob2 = d[t0:t1]
            if (struct.pack('<I', TR_UBOOT) not in blob2 and
                    struct.pack('<I', TR_UBOOT_MOV) not in blob2):
                fail.append('trampoline u-boot entry missing')
            # SCTLR mask must clear V/XP (0xEF3FC7FA); absent -> U-Boot
            # vectors to 0xFFFF0000 on its first IRQ
            if struct.pack('<I', 0xEF3FC7FA) not in blob2:
                fail.append('trampoline SCTLR mask 0xEF3FC7FA missing')
        # arm-path hook literals: PE_halt_restart pointer + claimed alias
        if struct.pack('<I', HALT_PTR_VA) not in d:
            fail.append('PE_halt_restart hook 0x80266500 missing')
        if struct.pack('<I', ALIAS_VA) not in d:
            fail.append('TTBR1 fault-slot alias 0x88000000 missing')
        if struct.pack('<I', ALIAS_SECT) not in d:
            fail.append('alias section descriptor 0x0000040E missing')
        # kernel-log breadcrumbs: the "windows forced" line is gone for
        # good, and a release build carries no IOLog call and no payload
        # breadcrumb string at all (DEBUG builds are the exception and must
        # be verified with their -DDEBUG flag on the command line). The
        # IOLog search is scoped to __TEXT (code + literal pool): the .set
        # constant itself survives as an N_ABS symbol in __LINKEDIT.
        if b'windows forced' in d:
            fail.append('stale "n72: windows forced" breadcrumb present')
        if not debug:
            if struct.pack('<I', IOLOG) in d[text[3]:text[3] + text[4]]:
                fail.append(f'IOLog address {IOLOG:#x} in a release build '
                            '(DEBUG build, or stale objects: make clean)')
            if any(s in d for s in BREADCRUMBS):
                fail.append('payload breadcrumb strings in a release build')
        # verified patch table: all five triples as consecutive literal words
        for addr, exp, new in WTABLE:
            trip = struct.pack('<III', addr, exp, new)
            if d.find(trip) < 0:
                fail.append(f'patch-table entry {addr:#x} not found')
    if fail:
        print(f'{path}: FAIL')
        for f in fail:
            print(f'  - {f}')
        return 1
    print(f'{path}: OK (entry 0x{pc:x}, size 0x{len(d):x})')
    return 0


if __name__ == '__main__':
    args = sys.argv[1:]
    debug = False
    for a in args:                                       # forwarded MARKFLAGS
        if a == '-DDEBUG':
            debug = True
        elif a.startswith('-DDEBUG='):
            debug = a.split('=', 1)[1] not in ('0', '')
    paths = [a for a in args if not a.startswith('-D')]
    raise SystemExit(max(check(p, debug) for p in paths))
