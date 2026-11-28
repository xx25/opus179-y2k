import sys, struct
import os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from emu import Opus

ORIG, PAT = sys.argv[1], sys.argv[2]
HDR = 0x5362                      # in-memory FTS-0001 msg header (date at +0x90)
DATE, STAMP = HDR + 0x90, HDR + 0xB0

def stamp_str(w0, w1):
    y = (w0 >> 9) + 1980; m = (w0 >> 5) & 15; d = w0 & 31
    return '%04d-%02d-%02d %02d:%02d:%02d' % (y, m, d, w1 >> 11, (w1 >> 5) & 63, (w1 & 31) * 2)

def normalise(exe, s):
    o = Opus(exe, date=(2026, 11, 27))
    o.wr(DATE, s.encode().ljust(20, b'\0'))
    o.call(0x7213)
    return o.rds(DATE).decode('latin1'), stamp_str(o.w16(STAMP), o.w16(STAMP + 2))

def fmt(exe, f, w0, w1=0x6000):
    o = Opus(exe)
    o.wr(0x5f00, f.encode() + b'\0')
    o.wr(0x5f40, struct.pack('<HH', w0, w1))
    o.wr(0x5f80, b'\0' * 40)
    o.call(0x6ff9, ax=0x5f00, bx=0x5f80, dx=0x5f40)
    return o.rds(0x5f80).decode('latin1')

def pack(y, m, d):
    return ((y - 1980) << 9) | (m << 5) | d

print('== message date normaliser (FTSC/SEAdog text -> header string + Opus stamp)')
cases = ['31 Dec 99  23:59:59', '01 Jan 00  00:00:01', '29 Feb 00  12:00:00',
         '15 Jun 07  08:30:00', '27 Nov 26  10:11:12', '01 Jan 79  00:00:00',
         '01 Jan 80  00:00:00', '01 Jan 100  12:34:56', 'Sat 01 Jan 00 12:34',
         'Fri 27 Nov 26 10:11']
ok = True
for c in cases:
    a = normalise(ORIG, c); b = normalise(PAT, c)
    print('  %-22r orig: %-22r %s' % (c, a[0], a[1]))
    print('  %-22s  new: %-22r %s' % ('', b[0], b[1]))

print('== %Y date formatter (format "%B-%D-%Y", "%D %C %Y")')
for y in (1999, 2000, 2001, 2009, 2026, 2079):
    w = pack(y, 3, 7)
    print('  %d  orig: %-12r %-14r new: %-12r %r' % (
        y, fmt(ORIG, '%B-%D-%Y', w), fmt(ORIG, '%D %C %Y', w),
        fmt(PAT, '%B-%D-%Y', w), fmt(PAT, '%D %C %Y', w)))

print('== overlay display sites (value pushed for the 2-digit/4-digit year)')
from unicorn.x86_const import UC_X86_REG_SP, UC_X86_REG_AX, UC_X86_REG_BX
def top(o):
    sp = o.u.reg_read(UC_X86_REG_SP); return struct.unpack('<H', o.rd(sp, 2))[0]
for y in (1999, 2000, 2026, 2079):
    w = pack(y, 3, 7); row = []
    for exe in (ORIG, PAT):
        o = Opus(exe); o.wr(0x5e00, b'\0'*0x40); o.wr(0x5e14, struct.pack('<H', w))
        o.run(0x11d82, 0x11d8d, si=0x5e00); a = top(o)                      # file list
        o = Opus(exe); o.wr(0x5e00, b'\0'*0x40); o.wr(0x5e1e, struct.pack('<H', w))
        o.run(0x12377, 0x12384, bx=0x5e00, ax=0x1234); b = top(o)          # upload date
        ax = o.u.reg_read(UC_X86_REG_AX); bx = o.u.reg_read(UC_X86_REG_BX)
        assert ax == 0x1234 and bx == w, (hex(ax), hex(bx))
        o = Opus(exe)                                                       # new-files-since
        o.run(0x12f43, 0x12f47, si=(y - 1900) - 80 if y - 1900 > 80 else y - 1900); c = top(o)
        o = Opus(exe); o.wr(0x5e00, struct.pack('<6H', 0, 0, 0, 7, 2, y - 1900))
        o.run(0x2d943, 0x2d946, si=0x5e00); e = top(o)                      # expiry
        row.append('%3d %3d %3d %4d' % (a, b, c, e))
    print('  %d  orig: %s   new: %s' % (y, row[0], row[1]))
o = Opus(PAT); print('  expiry format now:', o.rds(0x18c8))

print('== file date styles 1..7 (overlay 157, fn 0x36d9c)')
for y in (1999, 2000, 2026):
    for exe, tag in ((ORIG, 'orig'), (PAT, ' new')):
        out = []
        for style in range(1, 8):
            o = Opus(exe, date=(y, 11, 27))
            o.wr(0x419c, struct.pack('<H', style)); o.wr(0x5f80, b'\0' * 40)
            o.call(0x36d9c, bx=0x5f80)
            out.append(o.rds(0x5f80).decode('latin1'))
        print('  %d %s: %r' % (y, tag, out))
