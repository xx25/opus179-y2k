"""Microsoft EXEPACK: unpack in memory, and map unpacked bytes back to the file.

OUDL.EXE, CON2.EXE, CONFILE.EXE and SPICE.EXE of Opus 1.79 are EXEPACK'd.
EXEPACK only compresses runs of one repeated byte; everything else is kept
as literal "copy" blocks. A patch that lands inside a copy block can be made
in the packed file itself, so the patched file stays packed and the same size.
"""
import struct

SIG = b'RB'
ERR = b'Packed file is corrupt'


def is_packed(d):
    mz = struct.unpack('<14H', d[:28])
    stub = mz[4] * 16 + mz[11] * 16
    return d[stub + 14:stub + 16] == SIG or d[stub + 16:stub + 18] == SIG


def unpack(d):
    """Return (image, entry, relocs, srcmap).

    image   the unpacked load image (what DOS would see without EXEPACK)
    entry   (cs, ip, ss, sp) of the real program
    relocs  [(seg, off)] of the real program
    srcmap  dict: image offset -> file offset, for bytes from copy blocks
    """
    mz = struct.unpack('<14H', d[:28])
    hdr = mz[4] * 16
    stub = hdr + mz[11] * 16
    if d[stub + 14:stub + 16] == SIG:
        rip, rcs, _ms, _sz, rsp, rss, dlen = struct.unpack('<7H', d[stub:stub + 14])
    elif d[stub + 16:stub + 18] == SIG:
        rip, rcs, _ms, _sz, rsp, rss, dlen, _sk = struct.unpack('<8H', d[stub:stub + 16])
    else:
        raise ValueError('not EXEPACK')
    packed = bytearray(d[hdr:stub])
    buf = bytearray(dlen * 16)
    buf[:len(packed)] = packed
    origin = list(range(len(packed))) + [None] * (len(buf) - len(packed))
    src = len(packed) - 1
    while buf[src] == 0xff:
        src -= 1
    dst = len(buf)
    while True:
        cmd = buf[src]
        n = (buf[src - 1] << 8) | buf[src - 2]
        src -= 3
        if cmd & 0xfe == 0xb0:
            v = buf[src]; src -= 1
            buf[dst - n:dst] = bytes([v]) * n
            origin[dst - n:dst] = [None] * n
        elif cmd & 0xfe == 0xb2:
            buf[dst - n:dst] = buf[src - n + 1:src + 1]
            origin[dst - n:dst] = origin[src - n + 1:src + 1]
            src -= n
        else:
            raise ValueError('bad EXEPACK command %02x' % cmd)
        dst -= n
        if cmd & 1:
            break
    r = d.index(ERR, stub) + len(ERR)
    relocs = []
    for seg in range(16):
        cnt = struct.unpack('<H', d[r:r + 2])[0]; r += 2
        for _ in range(cnt):
            relocs.append((seg * 0x1000, struct.unpack('<H', d[r:r + 2])[0])); r += 2
    srcmap = {i: hdr + o for i, o in enumerate(origin) if o is not None}
    return bytes(buf), (rcs, rip, rss, rsp), relocs, srcmap
