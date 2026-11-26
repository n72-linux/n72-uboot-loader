#!/usr/bin/env python3
"""independent static validation — every claim checked against the
binaries themselves. Read-only; exits nonzero on any failure.

Inputs (read from the current directory; overridable via argv):
  kernelcache.dec  — stock 8C148 kernel   (argv[1])
"""
import struct, sys

K  = open(sys.argv[1] if len(sys.argv) > 1 else 'kernelcache.dec', 'rb').read()
ks = open('kern_sploit.bin','rb').read()
pk = open('picker.bin','rb').read()

ok = []
def chk(name, cond, detail=''):
    ok.append((name, bool(cond), detail))
def w(b,o): return struct.unpack_from('<I', b, o)[0]

def macho(d):
    i = d.find(bytes.fromhex('cefaedfe'))
    ncmds, = struct.unpack_from('<I', d, i+16)
    off=i+28; segs={}; syms={}; pc=None
    for _ in range(ncmds):
        cmd,size = struct.unpack_from('<II', d, off)
        if cmd==1:
            seg,vm,vs,fo,fs,mp,ip = struct.unpack_from('<16s6I', d, off+8)
            segs[seg.rstrip(b'\0').decode()]=(vm,vs,fo,fs,mp,ip)
        elif cmd==5:
            pc = struct.unpack_from('<17I', d, off+16)[15]
        elif cmd==2:
            symoff,nsyms,stroff,strsize = struct.unpack_from('<4I', d, off+8)
            strs=d[stroff:stroff+strsize]
            for k in range(nsyms):
                x,t,s,dd,v = struct.unpack_from('<IBBHI', d, symoff+k*12)
                if t & 0x0e:
                    e=strs.index(b'\0',x); syms[strs[x:e].decode()]=v
        off+=size
    return segs,pc,syms

S,P,SY = macho(ks)
S2,P2,SY2 = macho(pk)

# 1. wtable expecteds vs the actual stock kernelcache words
WTABLE = [
    (0x803B508C, 0xE3A04000, 0xE3A04001, 0x37E08C),
    (0x801DC5D0, 0xD00B2800, 0x47702001, 0x1DB5D0),
    (0x80183E08, 0xD10B2C00, 0xE00B2C00, 0x182E08),
    (0x8024CAC4, 0x00000000, 0x00000001, 0x24BAC4),
    (0x80267038, 0x00000001, 0x00000000, 0x266038),
]
for addr, exp, new, off in WTABLE:
    chk(f'stock {addr:#x} == expect {exp:#x}', w(K,off)==exp, hex(w(K,off)))

# 2. hook site (sb_eval at 0x803D1B94 in __PRELINK_TEXT fo 0x39AB94, and PE_halt_restart at 0x80266500)
chk('halt-ptr global stock == 0', w(K,0x265500)==0, hex(w(K,0x265500)))
# Overwritten 12 bytes at 0x803D1B94 (fo 0x39AB94) must be push {r4-r7,lr}; add r7,sp,#12; push {r8,sl,fp}
chk('sb_eval prologue[0] push {r4-r7,lr}', w(K,0x39AB94)==0xE92D40F0, hex(w(K,0x39AB94)))
chk('sb_eval prologue[1] add r7,sp,#12',   w(K,0x39AB98)==0xE28D700C, hex(w(K,0x39AB98)))
chk('sb_eval prologue[2] push {r8,sl,fp}', w(K,0x39AB9C)==0xE92D0D00, hex(w(K,0x39AB9C)))

# 3. kern_sploit.bin layout contract
# (instruction-level semantics — BLX encoding/target, pc-relative reach —
#  are verified with Ghidra during review; these checks assert the fixed
#  byte contract and structure only, no instruction decoding)
chk('ks prefix e1a0@0x10000', ks[0x4000:0x4002]==bytes.fromhex('e1a0'))
chk('ks wrapper blx bytes @0x10002', ks[0x4002:0x4006]==bytes.fromhex('00f01ae8'),
    ks[0x4002:0x4006].hex())
chk('ks entry==start', P==SY['start'])
chk('ks entry inside TEXT', S['__TEXT'][0] <= P < S['__TEXT'][0]+S['__TEXT'][1])
chk('ks TEXT executable', S['__TEXT'][5] & 4, hex(S['__TEXT'][5]))
chk('ks DATA writable', S['__DATA'][5] & 2, hex(S['__DATA'][5]))
chk('ks _payload@0x10002', SY.get('_payload')==0x10002)
chk('ks _real_payload@0x10038', SY.get('_real_payload')==0x10038)
chk('ks prologue push r4-r8,lr', ks[0x4038:0x403c]==bytes.fromhex('f0412de9'))
sh0 = SY['_sb_hook'] - S['__TEXT'][0] + S['__TEXT'][2]
sh1 = SY['_sb_hook_end'] - S['__TEXT'][0] + S['__TEXT'][2]
shb = ks[sh0:sh1]
chk('ks _sb_hook size <= 0x1000', 0 < len(shb) <= 0x1000, hex(len(shb)))
chk('ks _sb_hook sentinel', struct.pack('<I', 0xBEEFFACE) in shb)
chk('ks _sb_hook no greenpois0n spillover', b'Entering patch_kernel' not in ks and b'/usr/bin/animate' not in ks)

# 4. reboot trampoline
t0 = SY['_reboot_tramp']; t1 = SY['_reboot_tramp_end']
fo = t0 - S['__TEXT'][0] + S['__TEXT'][2]
size = t1-t0
chk('tramp size < 0x300', 0 < size < 0x300, hex(size))
chk('tramp word0 cpsid ifa (ARMv6)', w(ks,fo)==0xF10C01C0, hex(w(ks,fo)))
chk('tramp magic K27N @+0x08', w(ks,fo+0x08)==0x4E37324B, hex(w(ks,fo+0x08)))
tb = ks[fo:fo+size]
for marker, name in ((0x55555555,'DACR'), (0xEF3FC7FA,'SCTLR mask'),
                     (0x0000040E,'alias section desc')):
    chk(f'tramp {name} literal', struct.pack('<I', marker) in tb)
chk('tramp u-boot entry (lit or mov)',
    struct.pack('<I',0x0B000000) in tb or struct.pack('<I',0xE3A0440B) in tb)
# NOTE: pc-relative literal reach (all loads internal to the copied
# template) is a per-build property verified with Ghidra during review;
# deliberately not re-derived by a local decoder here.

# 5. bootreq
bq = SY['_bootreq']
chk('_bootreq present', bq != 0)
bfo = bq - S['__DATA'][0] + S['__DATA'][2]
chk('bootreq magic init', w(ks,bfo)==0x4E37324B, hex(w(ks,bfo)))
chk('bootreq in DATA (writable)', S['__DATA'][0] <= bq < S['__DATA'][0]+S['__DATA'][1])

# 6. picker
chk('picker entry==start', P2==SY2['start'])
chk('picker size sane', len(pk) < 0x20000, hex(len(pk)))
# no tfp0/vm imports left
chk('picker no mach vm imports', b'_task_for_pid' not in pk and b'_vm_write' not in pk)

fails = [x for x in ok if not x[1]]
for n,g,det in ok: print(f"{'PASS' if g else 'FAIL'}  {n:48s} {det}")
print(f"\n{len(ok)-len(fails)}/{len(ok)} passed")
sys.exit(1 if fails else 0)
