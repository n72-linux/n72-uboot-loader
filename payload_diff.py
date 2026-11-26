#!/usr/bin/env python3
"""payload_diff.py — semantic listing of the payload code in a kern_sploit.bin.

Disassembles _real_payload..rq_done(pop) with the host llvm-objdump and
normalises every PC-relative thing so that two builds can be diffed on
meaning rather than on addresses:
  - branch targets      -> <label> (symbol) or rel=<offset from PC+8>
  - literal-pool loads  -> lit=<value|symbol>
  - data after the code (wtable, strings, pool) is listed as words
  - the trampoline (_reboot_tramp.._blob) is hashed (it must be byte-identical)
usage: payload_diff.py <kern_sploit.bin>
"""
import hashlib
import re
import struct
import subprocess
import sys

OBJDUMP = '/usr/bin/objdump'


def load(path):
    d = open(path, 'rb').read()
    i = d.find(bytes.fromhex('cefaedfe'))
    ncmds, = struct.unpack_from('<I', d, i + 16)
    off = i + 28
    text = None
    syms = {}       # name -> (value, type, sect)
    by_addr = {}    # (sect) address -> [names]
    for _ in range(ncmds):
        cmd, size = struct.unpack_from('<II', d, off)
        if cmd == 0x1:
            seg, vm, vs, fo, fs = struct.unpack_from('<16s4I', d, off + 8)
            if seg.rstrip(b'\0') == b'__TEXT':
                text = (vm, vs, fo, fs)
        elif cmd == 0x2:
            symoff, nsyms, stroff, strsize = struct.unpack_from('<4I', d, off + 8)
            strs = d[stroff:stroff + strsize]
            for k in range(nsyms):
                x, t, s, dd, v = struct.unpack_from('<IBBHI', d, symoff + k * 12)
                if t & 0x0e:
                    e = strs.index(b'\0', x)
                    name = strs[x:e].decode()
                    syms[name] = (v, t & 0x0e, s)
                    if s:
                        by_addr.setdefault(v, []).append(name)
        off += size
    return d, text, syms, by_addr


def main(path):
    d, text, syms, by_addr = load(path)
    tvm, tvs, tfo, tfs = text

    def rd32(vm):
        return struct.unpack_from('<I', d, vm - tvm + tfo)[0]

    def name_of(val):
        """absolute symbols (the .set constants) first, then a section symbol"""
        for n, (v, t, s) in syms.items():
            if s == 0 and v == val and t == 0x02:
                return n
        names = by_addr.get(val)
        if names:
            return '|'.join(sorted(names))
        lo = max((a for a in by_addr if a <= val), default=None)
        if lo is not None and val - lo < 0x400:
            return '%s+%#x' % ('|'.join(sorted(by_addr[lo])), val - lo)
        return None

    lo = syms['_real_payload'][0]
    rq_done = syms['rq_done'][0]
    hi = rq_done + 4                     # the pop {r4-r8, pc} is one word
    out = subprocess.run(
        [OBJDUMP, '-d', '--start-address=%#x' % lo, '--stop-address=%#x' % hi, path],
        capture_output=True, text=True, check=True).stdout
    lines = []
    line_re = re.compile(r'^\s*([0-9a-f]+):\s+([0-9a-f]{8})\s+(.*)$')
    for ln in out.splitlines():
        m = line_re.match(ln)
        if not m:
            continue
        addr = int(m.group(1), 16)
        txt = re.sub(r'\s+', ' ', m.group(3)).strip()
        txt = re.sub(r'\s+@ imm = .*$', '', txt)
        mnem, _, ops = txt.partition(' ')
        ops = ops.strip()
        comment = ''
        if '@' in ops:
            ops, comment = ops.split('@', 1)
            ops, comment = ops.strip(), comment.strip()
        # branch targets
        if mnem.startswith('b') and mnem not in ('bic', 'bfi', 'bx', 'blx', 'bkpt'):
            tm = re.match(r'^(0x[0-9a-f]+)(?:\s+<([^>+]+)(\+0x[0-9a-f]+)?>)?$', ops)
            if tm:
                tgt = int(tm.group(1), 16)
                lab = tm.group(2)
                if lab:
                    ops = '<%s%s>' % (lab, tm.group(3) or '')
                else:
                    ops = 'rel=%+#x' % (tgt - (addr + 8))
        # literal loads: [pc, #imm]  with the "@ 0xADDR <sym+off>" comment
        if '[pc, #' in ops and comment:
            pm = re.match(r'^(0x[0-9a-f]+)', comment)
            if pm:
                pva = int(pm.group(1), 16)
                val = rd32(pva)
                nm = name_of(val)
                ops = re.sub(r'\[pc, #[^\]]+\]', '[lit]', ops)
                ops += '  ; lit=%#010x%s' % (val, ' <%s>' % nm if nm else '')
        lines.append('%-8s %s' % (mnem, ops))
    print('## code _real_payload..rq_done: %d instructions (%d bytes)' % (len(lines), len(lines) * 4))
    print('\n'.join(lines))

    # data between the code and the trampoline
    t0 = syms['_reboot_tramp'][0]
    print('## data %#x..%#x (%d bytes) as words, symbol-resolved' % (hi, t0, t0 - hi))
    for va in range(hi, t0, 4):
        val = rd32(va)
        nm = name_of(val) or ''
        raw = d[va - tvm + tfo: va - tvm + tfo + 4]
        asc = ''.join(chr(c) if 32 <= c < 127 else '.' for c in raw)
        print('%#07x: %08x %-34s %s' % (va, val, nm, '|%s|' % asc))

    # trampoline + blob must be byte-identical between builds
    a = syms['_reboot_tramp'][0] - tvm + tfo
    b = syms['_blob'][0] - tvm + tfo
    tb = d[a:b]
    print('## trampoline _reboot_tramp.._blob: %d bytes sha1 %s' % (len(tb), hashlib.sha1(tb).hexdigest()))
    blob = d[b:b + 4096]
    print('## blob 4096 bytes sha1 %s' % hashlib.sha1(blob).hexdigest())


if __name__ == '__main__':
    main(sys.argv[1])
