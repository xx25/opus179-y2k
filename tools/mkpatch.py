#!/usr/bin/env python3
"""Y2K patch for Opus-CBCS 1.79 OPUS.EXE (263264 bytes, 1997-04-30).

usage: mkpatch.py ORIGINAL.EXE PATCHED.EXE

Every patch site is checked against the original bytes before writing.
Code is MSC + PLINK86 overlays; root and all overlays share one code
segment (CS=0, image base = file 0x1200), so near calls work everywhere.
"""
import struct, sys, re

ROOT = 0x1200          # file offset of load image (CS:0000)
OVT  = 0x7dca          # PLINK86 overlay table (16-byte entries)
DSB  = 0x3a4c0         # file offset of DGROUP (DS:0000)

def overlays(d):
    ents = []
    i = 0
    while True:
        s, e, x, fp, sz, w6, w8 = struct.unpack('<HHHIHHH', d[OVT+16*i:OVT+16*i+16])
        if fp == 0 or fp*16 >= len(d) or e - s != sz:
            break
        ents.append((fp*16, sz*16, s))
        i += 1
    return ents

def lin(ents, fo):
    """CS offset at which the byte at file offset fo executes."""
    for f, sz, seg in ents:
        if f <= fo < f + sz:
            return seg*16 + fo - f
    assert ROOT <= fo < 0x98e0, hex(fo)
    return fo - ROOT

def main(src, dst):
    d = bytearray(open(src, 'rb').read())
    assert len(d) == 263264, 'unexpected OPUS.EXE size'
    ents = overlays(d)
    assert len(ents) == 188
    patches = []

    def call(at, target_fo):
        rel = (lin(ents, target_fo) - (lin(ents, at) + 3)) & 0xffff
        return b'\xe8' + struct.pack('<H', rel)

    def jmp_near(at, target_fo):
        rel = (lin(ents, target_fo) - (lin(ents, at) + 3)) & 0xffff
        return b'\xe9' + struct.pack('<H', rel)

    def P(fo, old, new, why):
        old = bytes.fromhex(old)
        assert len(new) == len(old), (hex(fo), len(new), len(old))
        assert bytes(d[fo:fo+len(old)]) == old, 'site %x does not match original' % fo
        patches.append((fo, old, new, why))

    # --- helper Y2KYEAR in root padding (file 0x7c25..0x7c2f, 11 free bytes)
    #   entry1 (0x7c25): AL = high byte of a DOS/Opus date word -> AX = year % 100
    #   entry2 (0x7c27): AL = years since 1980                    -> AX = year % 100
    H1, H2 = 0x7c25, 0x7c27
    helper = bytes.fromhex(
        'd0e8'      # shr al,1
        '2c14'      # sub al,20        ; years since 2000
        '7302'      # jnb done
        '0464'      # add al,100       ; 19xx -> 80..99
        '98'        # cbw              ; al < 128
        'c3')       # ret
    P(H1, '00'*10, helper, 'root helper: (stamp year + 1980) mod 100')

    # 1. message date normaliser (writes FTSC "DD Mon YY  HH:MM:SS"):
    #    year = (stamp>>9)+80 printed %02d -> "100" in 2000, overruns 20-byte field
    at = 0x7399
    new = bytes.fromhex('a01354') + call(at+3, H1) + bytes.fromhex('50 90909090')
    P(at, 'b109 a11254 d3e8 055000 50', new, 'FTSC date writer: year mod 100')

    # 2. date packer: 2-digit years 00..79 were stored as 1980..2059
    #    (year 00 -> 1980).  New: y>1980 -> y-1980 ; y>=80 -> y-80 ; y<80 -> y+20
    #    Also accepts "100".."127" (tm_year style) as 2000..2027, and 1980 itself.
    P(0x717c, '7606', bytes.fromhex('7206'), 'date packer: 1980 is 4-digit year')
    P(0x7184, '83fa50 7603 83ea50',
      bytes.fromhex('83ea50 7303 83c264'), 'date packer: window 00-79 -> 2000-2079')

    # 3. %Y token of the stamp date formatter (user-visible dates):
    #    year+80 printed %02d into a 2-char slot; 0 means "omit", so use -1 for 00
    at = 0x712c
    new = (bytes.fromhex('8b5efa 8a4701') + call(at+6, H1) +
           bytes.fromhex('97') + b'\xeb' + bytes([(0x7106 - (at+12)) & 0xff]))
    P(at, 'b109 8b5efa 8b3f d3ef 83c750', new, 'date formatter %Y: mod 100, 00 kept')

    # 4. file list date "%02d-%02d-%02d" (overlay 21)
    at = 0x11d82
    new = bytes.fromhex('8a4415') + call(at+3, H1) + bytes.fromhex('90909090')
    P(at, 'b109 8b4414 d3e8 055000', new, 'file list date: year mod 100')

    # 5. "Uploaded by ... On: %2d-%02d-%02d" (overlay 21); AX must survive
    at = 0x12377
    new = (bytes.fromhex('8b5f1e 92 8ac7') + call(at+6, H1) +
           bytes.fromhex('92 52 9090'))
    P(at, 'b109 8b571e 8bda d3ea 83c250 52', new, 'upload date: year mod 100')

    # 6. "Files Uploaded/Added since %d/%02d/%02d" (overlay 24)
    #    lea ax,[si+50h] -> call stub in overlay padding: mov ax,si ; jmp entry2
    stub = 0x130fa          # after "ret 6" (c2 06 00) ending at 0x130f9
    P(stub, '00'*5, bytes.fromhex('8bc6') + jmp_near(stub+2, H2), 'ovl24 stub')
    P(0x12f43, '8d4450', call(0x12f43, stub), 'new-files-since date: year mod 100')

    # 7. subscription expiry "%s %02u, 19%02d" with tm_year -> "19100" (overlay 108)
    #    push [si+0Ah] -> call stub that pushes tm_year+1900; format -> "%s %02u, %u"
    stub = 0x2d9f2
    P(stub, '00'*10, bytes.fromhex('59 8b440a 056c07 50 ffe1'), 'ovl108 stub')
    P(0x2d943, 'ff740a', call(0x2d943, stub), 'expiry date: push tm_year+1900')
    fmt = DSB + 0x18c8
    P(fmt, (b'%s %02u, 19%02d\0').hex(), b'%s %02u, %u\0\0\0\0\0', 'expiry date format')

    # 8. file date styles (overlay 157, fn 0x36d9c, style = [0x419c] from config):
    #    style 7 "%02u %s 19%02u " printed year%100 after a literal "19" -> "1926".
    #    Keep the full year in [bp-2] and merge the style 4/7 branches:
    #      s4: push dx        ; mov word [bp-2],fmt4 ; jmp common
    #      s7: push [bp-2]    ; mov word [bp-2],fmt7
    #      common: mov ax,[bp-4] ; add ax,1ffh ; call monthname ; push ax
    #              push [bp-6] ; mov ax,[bp-2] ; nop*4 ; (0x36e22: push ax ...)
    P(0x36dbe, '8956fe', bytes.fromhex('909090'), 'file date: keep full year in [bp-2]')
    rel = struct.unpack('<h', bytes(d[0x36e06:0x36e08]))[0]
    monthname = (lin(ents, 0x36e08) + rel) & 0xffff            # CS offset of callee
    s4, s7 = 0x36dfe, 0x36e06
    common = s7 + 8
    body = bytes.fromhex('52 c746fe5625') + b'\xeb' + bytes([common - (s4 + 8)])
    body += bytes.fromhex('ff76fe c746fe6425')
    c_call = common + 6
    body += bytes.fromhex('8b46fc 05ff01') + b'\xe8' + struct.pack(
        '<H', (monthname - (lin(ents, c_call) + 3)) & 0xffff)
    body += bytes.fromhex('50 ff76fa 8b46fe 90909090')
    P(s4, '52 8b46fc 05ff01 e8486c 50 ff76fa b85625 eb11'
          '52 8b46fc 05ff01 e8356c 50 ff76fa b86425', body, 'file date styles 4/7 merged')
    P(0x36dd3, '743c', b'\x74' + bytes([s7 - 0x36dd5]), 'file date: style 7 entry')
    fmt = DSB + 0x2564
    P(fmt, (b'%02u %s 19%02u \0').hex(), b'%02u %s %u \0\0\0\0\0', 'file date style 7 format')

    for fo, old, new, why in patches:
        d[fo:fo+len(new)] = new
    open(dst, 'wb').write(d)
    for fo, old, new, why in patches:
        print('%06X  %-24s -> %-24s %s' % (fo, old.hex(), new.hex(), why))

if __name__ == '__main__':
    main(*sys.argv[1:3])
