#!/usr/bin/env python3
"""Y2K patches for the Opus-CBCS 1.79 utilities.

usage: mkpatch_utils.py SRCDIR DSTDIR

SRCDIR holds the programs as they come in outil179.zip (and the two 1998
updates ptic179.exe and phtch179.exe). Each one is identified by size and
MD5; every patch site is checked against the original bytes before writing.
Every patched file has the same size as the original. The EXEPACK'd
programs (OUDL, CON2, CONFILE) are patched inside the packed file.

Utilities checked and found Y2K-safe (no patch): OEVENT, USERNDX, NACL,
CAYENNE, SPICE. See README.md.
"""
import hashlib, os, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import exepack

DUMPS = []   # (sites, formats, DGROUP offset) per program, for the tests

# --- the file-database record dump -------------------------------------------
# OFARE, OUDL, PTIC, PHATCH, CON2 and CONFILE share one routine that prints a
# file record's dates as "  %02d-%02d-%02d  %02d:%02d:%02d" (month-day-year).
# The year is (stamp >> 9) + 80: 100 in 2000, 126 in 2026. OFARE writes these
# lines into BADDATE.LST and its orphan/len0/missing lists; the others print
# them in verbose (/v) mode. Patch: add 1980 instead of 80, and print the year
# with %04d. Same number of bytes; no new code.

def dump(sites, fmts, dsb):
    DUMPS.append((sites, fmts, dsb))
    ps = []
    for s in sites:
        ps.append((s, '055000', '05bc07', 'record dump: year + 1980, not + 80'))
    for f in fmts:
        # "  %02d-%02d-%02d..." -> the third conversion is the year
        ps.append((dsb + f, (b'  %02d-%02d-%02d').hex(), (b'  %02d-%02d-%04d').hex(),
                   'record dump format: 4-digit year'))
    return ps

PROGRAMS = {
    'OFARE.EXE': dict(dump=len(DUMPS), size=58043, md5='8d0178448099ca1c0f3f5082d530caab',
        patches=dump([0x1e8f, 0x1ee6, 0x2cac, 0x2d3c],
                     [0x0a5a, 0x0a7d, 0x0fd3, 0x101b], 0xbe80)),
    'PTIC.EXE': dict(dump=len(DUMPS), size=69606, md5='8d24d832648daecf264205545de1d10a',
        patches=dump([0x11ce, 0x20eb, 0x2171], [0x060a, 0x0a26, 0x0a6e], 0xf070)),
    'PHATCH.EXE': dict(dump=len(DUMPS), size=110780, md5='80a34d43defe4b6134749b5346bae5f6',
        patches=dump([0x13a8, 0x825c, 0x82ea], [0x0681, 0x15f8, 0x1640], 0xc600)),
    # the January 1998 updates (ptic179.zip, phtch179.zip)
    'ptic179.exe': dict(dump=len(DUMPS), size=54483, md5='a293fa7d60e9037c0407088269da2fdb',
        patches=dump([0x11c2, 0x20ef, 0x2175], [0x0610, 0x0a2c, 0x0a74], 0xb680)),
    'phtch179.exe': dict(dump=len(DUMPS), size=57771, md5='c55bdffde20ed01fb794ecd1704ec1e5',
        patches=dump([0x12b0, 0x24cb, 0x2551], [0x0639, 0x0ad8, 0x0b20], 0xc250)),
    # EXEPACK'd: offsets are in the unpacked load image
    'OUDL.EXE': dict(dump=len(DUMPS), size=33710, md5='c5b71958bc2a879e44e800ce2ed50b5e', packed=True,
        patches=dump([0x116e, 0x11fe], [0x066b, 0x06b3], 0x6760)),
    'CON2.EXE': dict(dump=len(DUMPS), size=80230, md5='a37aa72ad76825c1ec834163007c7be4', packed=True,
        patches=dump([0x282c, 0x289a, 0x4349, 0x4410],
                     [0x0917, 0x093a, 0x0f6d, 0x0fb5], 0x10900)),
    'CONFILE.EXE': dict(dump=len(DUMPS), size=52846, md5='f80ae1f41bd1cec66b2e1589eab86f4c', packed=True,
        patches=dump([0x1d30, 0x1dc0], [0x0e9f, 0x0ee7], 0xa9f0)),
}

# --- OPUS-FAM -----------------------------------------------------------------
# MSC medium model with Microsoft LINK overlays (16 MZ overlays after the root).
FAM = []

# 1. of_date.c (root, fn 0x6b16): a date in the sysop's show_date/print_date
#    format, and the text the file-edit screen starts from ("mm-dd-yy").
#    The year arrives as tm_year (stamp year + 80, or localtime). "yy" was
#    sprintf("%02d", tm_year) cut to 2 chars: 2000 -> "10", 2026 -> "12".
#    "yyyy" was right. New: full year = tm_year + 1900; for exactly "yy" take
#    it mod 100; print with "%02d" (2026 stays 4 digits under %02d). Any
#    other run of y's gets the full year cut to its length, as "yyyy" did:
#    mod 100 under "yyy" would copy the NUL and end the date there.
FAM.append((0x6c99,
    '837eea04 750c 8b460a 056c07 50 b8950c eb06 ff760a b89a0c',
    '8b460a'        # mov ax,[bp+0Ah]      tm_year
    '056c07'        # add ax,1900
    '837eea02'      # cmp word [bp-16h],2  exactly "yy"?
    '7507'          # jne +7
    'b164'          # mov cl,100
    'f6f1'          # div cl               ah = year mod 100
    '8ac4'          # mov al,ah
    '98'            # cbw
    '50'            # push ax
    'b89a0c'        # mov ax,offset "%02d"
    '90',
    'date format: yy = year mod 100'))

# 2. overlay 7 (file edit screen), fn 0x31ced: (yy, dd, mm) -> DOS date.
#    Old: if y > 1900 then y -= 1900; year field = y ? y - 80 : 0.
#    A 2-digit year below 80 went negative: "01-01-00" -> 1980, "11-27-26"
#    -> 2054, and (with the display bug above) saving the edit screen of a
#    2026 file without touching the date rewrote it as 2040.
#    New: (0,0,0) stays 0 (blank date); y < 80 -> 2000 + y; y >= 80 is
#    tm_year (80..127 = 1980..2027). Callers pass a 2-digit year or tm_year.
FAM.append((0x31ced,
    '55 8bec 56 2bf6 817e066c07 7605 816e066c07 397606 7406 8b7606 83ee50'
    'b109 d3e6 8a460a 250f00 b105 d3e0 33c6 334608 5e 8be5 5d ca0600',
    '55 8bec'       # push bp ; mov bp,sp
    '8b4606'        # mov ax,[bp+6]        year
    '8bc8'          # mov cx,ax
    '0b4e08'        # or  cx,[bp+8]        day
    '0b4e0a'        # or  cx,[bp+0Ah]      month
    '741e'          # jz  done             blank date -> 0
    '3d5000'        # cmp ax,80
    '7303'          # jae +3
    '056400'        # add ax,100           00..79 -> 2000..2079
    '2d5000'        # sub ax,80            years since 1980
    'b104 d3e0'     # shl ax,4
    '8a560a'        # mov dl,[bp+0Ah]
    '80e20f'        # and dl,0Fh
    '0ac2'          # or  al,dl
    'b105 d3e0'     # shl ax,5
    '334608'        # xor ax,[bp+8]
    '5d'            # done: pop bp
    'ca0600'        # retf 6
    '9090909090',
    'edit screen: date window 00-79 = 2000-2079'))

# 3. overlay 7, fn 0x31bc4 (date check of the edit screen): a year divisible
#    by 4 is leap unless it is 00, so 29 Feb 2000 was refused.
FAM.append((0x31be3, '0bdb 7406', '90909090', 'edit screen: 2000 is a leap year'))

PROGRAMS['OPUS-FAM.EXE'] = dict(size=258551, md5='15001d2cc920aaefc4545587edbc268b',
                                patches=FAM)


class Mismatch(Exception):
    pass


def need(cond, why):
    if not cond:                             # not assert: python -O drops those
        raise Mismatch(why)


def patch(name, d):
    spec = PROGRAMS[name]
    need(len(d) == spec['size'], '%s: unexpected size %d' % (name, len(d)))
    need(hashlib.md5(d).hexdigest() == spec['md5'], '%s: unexpected MD5' % name)
    out = bytearray(d)
    if spec.get('packed'):
        img, _, _, srcmap = exepack.unpack(d)
    for at, old, new, why in spec['patches']:
        old, new = bytes.fromhex(old.replace(' ', '')), bytes.fromhex(new.replace(' ', ''))
        need(len(old) == len(new), '%s %x: length' % (name, at))
        if spec.get('packed'):
            need(img[at:at + len(old)] == old, '%s: site %x does not match' % (name, at))
            for i, b in enumerate(new):
                need(at + i in srcmap, '%s %x: byte in an EXEPACK fill run' % (name, at + i))
                fo = srcmap[at + i]
                need(out[fo] == old[i], '%s %x: packed byte differs' % (name, at + i))
                out[fo] = b
        else:
            need(d[at:at + len(old)] == old, '%s: site %x does not match' % (name, at))
            out[at:at + len(new)] = new
        yield at, old, new, why
    if spec.get('packed'):                   # the packed file must unpack to the patch
        img2 = exepack.unpack(bytes(out))[0]
        want = bytearray(img)
        for at, old, new, why in spec['patches']:
            new = bytes.fromhex(new.replace(' ', ''))
            want[at:at + len(new)] = new
        need(img2 == bytes(want), '%s: packed file does not unpack to the patch' % name)
    patch.result = bytes(out)


def main(src, dst):
    os.makedirs(dst, exist_ok=True)
    for name in PROGRAMS:
        d = open(os.path.join(src, name), 'rb').read()
        print('==', name)
        for at, old, new, why in patch(name, d):
            print('  %06X  %-26s -> %-26s %s' % (at, old.hex()[:26], new.hex()[:26], why))
        open(os.path.join(dst, name), 'wb').write(patch.result)


if __name__ == '__main__':
    main(*sys.argv[1:3])
