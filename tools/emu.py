"""Tiny real-mode harness for OPUS.EXE routines (unicorn, 16-bit)."""
import struct
from unicorn import Uc, UC_ARCH_X86, UC_MODE_16, UC_HOOK_INTR
from unicorn.x86_const import *

ROOT, OVT, DSB = 0x1200, 0x7dca, 0x3a4c0
CSEG, DSEG = 0x1000, 0x3000          # emulated segments
SENT = 0xFFF0                        # CS:FFF0 = hlt (return sentinel)

def overlays(d):
    ents, i = [], 0
    while True:
        s, e, x, fp, sz, w6, w8 = struct.unpack('<HHHIHHH', d[OVT+16*i:OVT+16*i+16])
        if fp == 0 or fp*16 >= len(d) or e - s != sz:
            break
        ents.append((fp*16, sz*16, s)); i += 1
    return ents

class Opus:
    def __init__(self, path, date=(2000, 1, 1), time=(12, 34, 56)):
        self.d = open(path, 'rb').read()
        self.ents = overlays(self.d)
        self.date, self.time = date, time
        u = self.u = Uc(UC_ARCH_X86, UC_MODE_16)
        u.mem_map(0, 0x100000)
        img = bytearray(self.d[ROOT:0xa2d0])                 # root + loader
        nrel, ro = struct.unpack('<H', self.d[6:8])[0], struct.unpack('<H', self.d[0x18:0x1a])[0]
        for i in range(nrel):                                # MZ relocations
            off, seg = struct.unpack('<HH', self.d[ro+4*i:ro+4*i+4])
            a = seg*16 + off
            img[a:a+2] = struct.pack('<H', (struct.unpack('<H', img[a:a+2])[0] + CSEG) & 0xffff)
        u.mem_write(CSEG*16, bytes(img))
        self.loader = (CSEG + 0x86e)*16 + 0x354              # PLINK86 overlay thunk target
        from unicorn import UC_HOOK_CODE
        u.hook_add(UC_HOOK_CODE, self._ovl, begin=self.loader, end=self.loader)
        u.mem_write(DSEG*16, self.d[DSB:])                   # DGROUP init data
        u.mem_write(CSEG*16 + SENT, b'\xf4')
        u.hook_add(UC_HOOK_INTR, self._int)
        self.loaded = None

    def load_ovl_for(self, fo):
        for f, sz, seg in self.ents:
            if f <= fo < f + sz:
                self.u.mem_write(CSEG*16 + seg*16, self.d[f:f+sz]); self.loaded = (f, sz, seg)
                return seg*16 + fo - f
        return fo - ROOT

    def _ovl(self, u, addr, size, _):
        # far call 086e:0354 / dw overlay# / jmp far target  -> load overlay, continue at jmp
        sp = u.reg_read(UC_X86_REG_SP); ss = u.reg_read(UC_X86_REG_SS)
        rip, rcs = struct.unpack('<HH', bytes(u.mem_read(ss*16 + sp, 4)))
        n = struct.unpack('<H', bytes(u.mem_read(rcs*16 + rip, 2)))[0]
        f, sz, seg = self.ents[n - 1] if self.ovl_base1 else self.ents[n]
        u.mem_write(CSEG*16 + seg*16, self.d[f:f+sz])
        u.reg_write(UC_X86_REG_SP, sp + 4)
        u.reg_write(UC_X86_REG_CS, rcs); u.reg_write(UC_X86_REG_IP, rip + 2)

    ovl_base1 = True

    def _int(self, u, intno, _):
        ah = u.reg_read(UC_X86_REG_AH)
        if intno == 0x21 and ah == 0x2a:
            y, m, dd = self.date
            u.reg_write(UC_X86_REG_CX, y); u.reg_write(UC_X86_REG_DH, m)
            u.reg_write(UC_X86_REG_DL, dd); u.reg_write(UC_X86_REG_AL, 6)
        elif intno == 0x21 and ah == 0x2c:
            h, mi, s = self.time
            u.reg_write(UC_X86_REG_CH, h); u.reg_write(UC_X86_REG_CL, mi)
            u.reg_write(UC_X86_REG_DH, s); u.reg_write(UC_X86_REG_DL, 0)
        else:
            raise RuntimeError('unhandled int %02x ah=%02x' % (intno, ah))

    # memory helpers (DS-relative)
    def wr(self, off, b): self.u.mem_write(DSEG*16 + off, b)
    def rd(self, off, n): return bytes(self.u.mem_read(DSEG*16 + off, n))
    def rds(self, off):
        b = self.rd(off, 80); return b[:b.index(0)] if 0 in b else b
    def w16(self, off): return struct.unpack('<H', self.rd(off, 2))[0]

    def regs(self, **r):
        for k, v in r.items():
            self.u.reg_write(getattr(__import__('unicorn.x86_const', fromlist=['x']), 'UC_X86_REG_' + k.upper()), v)

    def call(self, fo, stack=(), **r):
        """near-call routine at file offset fo; returns AX."""
        u = self.u
        ip = self.load_ovl_for(fo)
        for seg in ('CS',): u.reg_write(UC_X86_REG_CS, CSEG)
        for s in (UC_X86_REG_DS, UC_X86_REG_SS, UC_X86_REG_ES): u.reg_write(s, DSEG)
        sp = 0xFF00
        for w in list(stack)[::-1] + [SENT]:
            sp -= 2; self.wr(sp, struct.pack('<H', w))
        u.reg_write(UC_X86_REG_SP, sp); u.reg_write(UC_X86_REG_BP, 0xFF00)
        self.regs(**r)
        u.emu_start(CSEG*16 + ip, CSEG*16 + SENT, count=2000000)
        return u.reg_read(UC_X86_REG_AX)

    def run(self, fo, end_fo, **r):
        """execute straight-line snippet [fo, end_fo); return SP."""
        u = self.u
        ip = self.load_ovl_for(fo); end = self.load_ovl_for(end_fo)
        u.reg_write(UC_X86_REG_CS, CSEG)
        for s in (UC_X86_REG_DS, UC_X86_REG_SS, UC_X86_REG_ES): u.reg_write(s, DSEG)
        u.reg_write(UC_X86_REG_SP, 0xFF00)
        self.regs(**r)
        u.emu_start(CSEG*16 + ip, CSEG*16 + end, count=100000)
        return u.reg_read(UC_X86_REG_SP)
