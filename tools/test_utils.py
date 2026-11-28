#!/usr/bin/env python3
"""Run the patched routines of the Opus 1.79 utilities next to the originals.

usage: test_utils.py ORIGDIR PATCHEDDIR

16-bit x86 emulation (unicorn) of the real code: the record dumps of the
file-database tools up to their printf call, and OPUS-FAM's date display,
edit-screen date packer, date check and the edit-screen round trip
(display -> text -> packer) that rewrote file dates. Exits non-zero on a
failed check.
"""
import os, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from unicorn import Uc, UC_ARCH_X86, UC_MODE_16, UC_HOOK_INTR
from unicorn.x86_const import *
from capstone import Cs, CS_ARCH_X86, CS_MODE_16, CS_OP_MEM
from capstone.x86 import X86_REG_SI
import exepack, mkpatch_utils

ORIG, PAT = sys.argv[1], sys.argv[2]
FAIL = []

def check(cond, what):
    if not cond:
        FAIL.append(what); print('  FAIL', what)

def pack(y, m, d):
    return ((y - 1980) << 9) | (m << 5) | d

def unstamp(w):
    return '%04d-%02d-%02d' % ((w >> 9) + 1980, (w >> 5) & 15, w & 31)

def image(path):
    """(load image, header size, relocs) of a program, unpacking EXEPACK."""
    d = open(path, 'rb').read()
    if exepack.is_packed(d):
        img, _, rel, _ = exepack.unpack(d)
        return img, 0, rel
    mz = struct.unpack('<14H', d[:28])
    hdr = mz[4] * 16
    size = (mz[2] - 1) * 512 + mz[1] if mz[1] else mz[2] * 512
    rel = [struct.unpack('<HH', d[mz[12] + 4*i:mz[12] + 4*i + 4])[::-1] for i in range(mz[3])]
    return d[hdr:size], hdr, rel

class VM:
    def __init__(self):
        self.u = Uc(UC_ARCH_X86, UC_MODE_16)
        self.u.mem_map(0, 0x100000)
        self.u.mem_write(0xFFFF0, b'\xf4')                 # F000:FFF0 hlt = return
        self.stubs = {}                                # far entry -> python
        self.u.hook_add(UC_HOOK_INTR, self._int)

    def stub(self, lin, fn, pop=0):
        """Replace the far routine at lin with int 6xh ; retf pop; run fn there."""
        n = len(self.stubs)
        self.stubs[n] = fn
        self.u.mem_write(lin, bytes([0xcd, 0x60 + n, 0xca]) + struct.pack('<H', pop))

    def load(self, seg, img, relocs, base):
        img = bytearray(img)
        for s, o in relocs:
            a = s * 16 + o
            img[a:a+2] = struct.pack('<H', (struct.unpack('<H', img[a:a+2])[0] + base) & 0xffff)
        self.u.mem_write(seg * 16, bytes(img))

    def _int(self, u, intno, _):
        if intno - 0x60 not in self.stubs:
            raise RuntimeError('unexpected int %02x' % intno)
        self.stubs[intno - 0x60](u)

    def w(self, lin, b): self.u.mem_write(lin, b)
    def r(self, lin, n): return bytes(self.u.mem_read(lin, n))
    def s(self, lin):
        b = self.r(lin, 64); return b[:b.index(0)].decode('latin1')

    def farcall(self, cs, ip, ds, args):
        """args in [bp+6], [bp+8], ... order; returns (AX, DX)."""
        u = self.u
        ss, sp = ds, 0xFE00
        words = [0xFFF0, 0xF000] + list(args)
        for i, wd in enumerate(words):
            self.w(ss * 16 + sp + 2 * i, struct.pack('<H', wd & 0xffff))
        for r in (UC_X86_REG_DS, UC_X86_REG_ES, UC_X86_REG_SS): u.reg_write(r, ds)
        u.reg_write(UC_X86_REG_SP, sp); u.reg_write(UC_X86_REG_BP, 0)
        u.reg_write(UC_X86_REG_CS, cs)
        u.emu_start(cs * 16 + ip, 0xFFFF0, count=5000000)
        return u.reg_read(UC_X86_REG_AX), u.reg_read(UC_X86_REG_DX)

# --- 1. the record dumps --------------------------------------------------------
print('== record dumps (month-day-year as printf receives them)')
md = Cs(CS_ARCH_X86, CS_MODE_16); md.detail = True
CSEG, DSEG = 0x1000, 0x3000

# where each dump's date sequence starts ("mov cl,9" or the load of the stamp)
SEQ = {
    'OFARE.EXE': [0x1e88, 0x1edf, 0x2ca5, 0x2d33],
    'PTIC.EXE': [0x11c8, 0x20e5, 0x216b],
    'PHATCH.EXE': [0x13a2, 0x8255, 0x82e3],
    'ptic179.exe': [0x11bc, 0x20e9, 0x216f],
    'phtch179.exe': [0x12aa, 0x24c5, 0x254b],
    'OUDL.EXE': [0x1167, 0x11f5],
    'CON2.EXE': [0x2822, 0x2890, 0x4343, 0x4406],
    'CONFILE.EXE': [0x1d29, 0x1db7],
}

def run_dump(img, at, seq, stamp):
    """Run from the sequence start to the printf call; return its stack."""
    vm = VM(); u = vm.u
    vm.w(CSEG * 16, img)
    ins = list(md.disasm(img[seq:seq + 0x60], seq))
    call = next(i for i in ins if i.mnemonic in ('call', 'lcall'))
    for r in (UC_X86_REG_DS, UC_X86_REG_ES, UC_X86_REG_SS): u.reg_write(r, DSEG)
    u.reg_write(UC_X86_REG_SI, 0x8000); u.reg_write(UC_X86_REG_SP, 0xF000)
    u.reg_write(UC_X86_REG_AX, stamp); u.reg_write(UC_X86_REG_CS, CSEG)
    for i in ins:                        # the stamp goes where the sequence reads it
        if i.address >= call.address: break
        for op in i.operands:
            if op.type == CS_OP_MEM and op.size == 2:
                ea = op.mem.disp + (0x8000 if op.mem.base == X86_REG_SI else 0)
                vm.w(DSEG * 16 + (ea & 0xffff), struct.pack('<H', stamp))
    u.emu_start(CSEG * 16 + seq, CSEG * 16 + call.address, count=1000)
    sp = u.reg_read(UC_X86_REG_SP)
    return struct.unpack('<12H', vm.r(DSEG * 16 + sp, 24))

for name, spec in mkpatch_utils.PROGRAMS.items():
    if 'dump' not in spec:
        continue
    sites, fmts, dsb = mkpatch_utils.DUMPS[spec['dump']]
    for exe in (ORIG, PAT):
        img, h, _ = image(os.path.join(exe, name))
        line = []
        for k, seq in enumerate(SEQ[name]):
            fo = dsb + fmts[k]                       # format, as an image offset
            fo_img = fo - h
            fmt = img[fo_img:img.index(b'\0', fo_img)].decode().strip()
            vals = {}
            for y in (1999, 2000, 2026):
                st = list(run_dump(img, sites[k], seq - h, pack(y, 11, 27)))
                i = st.index(fmts[k])
                if st[i + 1] == DSEG: i += 1        # far pointer (CON2)
                vals[y] = fmt.split('  ')[0] % tuple(st[i + 1:i + 4])
            line.append(' '.join(vals[y] for y in (1999, 2000, 2026)))
            if exe == PAT:
                check(vals == {1999: '11-27-1999', 2000: '11-27-2000', 2026: '11-27-2026'},
                      '%s dump %x' % (name, sites[k]))
        print('  %-13s %-4s %s' % (name, 'orig' if exe == ORIG else 'new', ' | '.join(line)))

# --- 2. OPUS-FAM ------------------------------------------------------------------
print('== OPUS-FAM')
BASE = 0x1000
OVAREA = 0x1a85                          # overlay area: root paragraph 1A85h
OVSEG = BASE + OVAREA
DGRP = BASE + 0x1d79                     # DGROUP: file 0x20990

def fam(path):
    d = open(path, 'rb').read()
    img, h, rel = image(path)
    vm = VM()
    vm.load(BASE, img, rel, BASE)
    # overlay 7 (file edit screen): MZ at 0x30a00
    o = 0x30a00
    mz = struct.unpack('<14H', d[o:o + 28])
    oimg = d[o + mz[4] * 16:o + ((mz[2] - 1) * 512 + mz[1])]
    orel = [struct.unpack('<HH', d[o + mz[12] + 4*i:o + mz[12] + 4*i + 4])[::-1] for i in range(mz[3])]
    orel = [(sg - OVAREA, of) for sg, of in orel]   # relocs name the overlay area segment
    vm.load(OVSEG, oimg, orel, BASE)
    heap = [0x9000 * 16]
    def malloc(u):                       # size in AX -> DX:AX
        n = u.reg_read(UC_X86_REG_AX); a = heap[0]; heap[0] += (n + 15) & ~15
        u.reg_write(UC_X86_REG_AX, a & 15); u.reg_write(UC_X86_REG_DX, a >> 4)
    vm.stub((BASE + 0xe06) * 16 + 0x02, malloc)
    vm.stub((BASE + 0xe06) * 16 + 0x33, lambda u: None, 4)    # free (far ptr; callee pops)
    return vm

def root(fo):                            # file offset in the root -> (cs, ip)
    i = fo - 0x3200; return BASE + (i >> 4), i & 15

def ovl(fo):
    return OVSEG, fo - 0x30c00

def of_date(vm, fmt, stamp):
    vm.w(DGRP * 16 + 0x7000, fmt.encode() + b'\0')
    ax, dx = vm.farcall(*root(0x6ae6), DGRP, [0x7000, DGRP, stamp])
    return vm.s(dx * 16 + ax)

def packer(vm, y, d, m):
    return vm.farcall(*ovl(0x31ced), DGRP, [y, d, m])[0]

def valid(vm, d, m, y):
    return vm.farcall(*ovl(0x31bc4), DGRP, [d, m, y])[0] == 1

def from_text(vm, text):
    vm.w(DGRP * 16 + 0x7100, text.encode() + b'\0')
    return vm.farcall(*ovl(0x31c13), DGRP, [0x7100, DGRP])[0]

ORIGF, PATF = os.path.join(ORIG, 'OPUS-FAM.EXE'), os.path.join(PAT, 'OPUS-FAM.EXE')
print('  show_date / print_date format (of_date.c)')
for f in ('mm-dd-yy', 'yy-mm-dd', 'dd-mm-yyyy', 'yyy-mm-dd'):
    row = []
    for exe in (ORIGF, PATF):
        row.append(' '.join('%-10s' % of_date(fam(exe), f, pack(y, 3, 7)) for y in (1999, 2000, 2026)))
    print('    %-10s orig: %s  new: %s' % (f, row[0], row[1]))
for y, want in ((1999, '03-07-99'), (2000, '03-07-00'), (2026, '03-07-26'), (2079, '03-07-79')):
    check(of_date(fam(PATF), 'mm-dd-yy', pack(y, 3, 7)) == want, 'of_date yy %d' % y)
check(of_date(fam(PATF), 'dd-mm-yyyy', pack(2026, 3, 7)) == '07-03-2026', 'of_date yyyy')
check(of_date(fam(PATF), 'mm-dd-yy', 0).strip() == '', 'of_date blank date')
# not a real format, but OPUS-FAM accepts it: the date must not end at the year
check(of_date(fam(PATF), 'yyy-mm-dd', pack(2026, 3, 7)) == '202-03-07', 'of_date yyy')

print('  edit-screen packer (yy, dd, mm) -> stamp')
for args in ((99, 31, 12), (0, 1, 1), (26, 27, 11), (79, 1, 1), (80, 1, 1), (126, 27, 11), (0, 0, 0)):
    a, b = packer(fam(ORIGF), *args), packer(fam(PATF), *args)
    print('    %-14s orig: %s  new: %s' % (args, unstamp(a) if a else '0', unstamp(b) if b else '0'))
check(packer(fam(PATF), 0, 1, 1) == pack(2000, 1, 1), 'packer 00')
check(packer(fam(PATF), 26, 27, 11) == pack(2026, 11, 27), 'packer 26')
check(packer(fam(PATF), 99, 31, 12) == pack(1999, 12, 31), 'packer 99')
check(packer(fam(PATF), 126, 27, 11) == pack(2026, 11, 27), 'packer tm_year')
check(packer(fam(PATF), 0, 0, 0) == 0, 'packer blank')

print('  date check: 29 Feb')
for y in (96, 0, 4, 1):
    print('    29-02-%02d   orig: %-5s new: %s' % (y, valid(fam(ORIGF), 29, 2, y), valid(fam(PATF), 29, 2, y)))
check(valid(fam(PATF), 29, 2, 0), '29 Feb 2000')
check(not valid(fam(PATF), 29, 2, 1), '29 Feb 2001')

print('  edit screen saved without touching the date (stamp -> "mm-dd-yy" -> stamp)')
for y in (1999, 2000, 2026, 2079):
    row = []
    for exe in (ORIGF, PATF):
        vm = fam(exe)
        t = of_date(vm, 'mm-dd-yy', pack(y, 11, 27))
        s = from_text(vm, t)
        row.append('%-9r -> %s' % (t, unstamp(s)))
        if exe == PATF:
            check(s == pack(y, 11, 27), 'round trip %d' % y)
    print('    %d  orig: %s   new: %s' % (y, row[0], row[1]))
vm = fam(PATF); t = of_date(vm, 'mm-dd-yy', 0)
check(from_text(vm, t) == 0, 'round trip blank')

print('FAILED: %s' % ', '.join(FAIL) if FAIL else 'all checks passed')
sys.exit(1 if FAIL else 0)
