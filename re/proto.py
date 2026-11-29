import struct
M = (1 << 64) - 1
lib = open('work/libil2cpp.so', 'rb').read()
SB2 = lib[0x17c6000 + 0x6bb:0x17c6000 + 0x6bb + 256]


def ks(seed, sbox, n):
    x = seed
    out = bytearray()
    for _ in range(n):
        a = x ^ ((x << 13) & M)
        b = a ^ (a >> 7)
        c = b ^ ((b << 17) & M)
        w13 = ((c >> 16) & 0xffff) ^ ((c >> 8) & 0xffffffff) ^ ((c >> 24) & 0xffffffff)
        out.append(sbox[(w13 ^ (b & 0xffffffff)) & 0xff])
        x = c
    return bytes(out)


def dec(b, seed):
    return bytes(a ^ k for a, k in zip(b, ks(seed, SB2, len(b))))


d = open('work/enc.dat', 'rb').read()
h = dec(d[:0x420], 0x0bc63054f749465e)


def H(o):
    return struct.unpack('<i', h[o:o + 4])[0]


secs = [(0x40c, 0x410, -0x590, 0x6c826765719a7490),
        (0x3dc, 0x3e0, 0x1b3c, 0xcc8bfcb861d52fb5),
        (0x364, 0x368, 0x15e8, 0xde5227218909_0016),
        (0x58, 0x5c, 0xe8, 0x6931c60ce0d47f7b),
        (0x184, 0x188, -0xdc0, 0x6dfd12c9f8149cce),
        (0x94, 0x98, 0x1d14, 0x8ed31dd618067932),
        (0x394, 0x398, 0x1b6c, 0x8b3a90fd1786e807)]

if __name__ == '__main__':
    for k, (po, so, dl, seed) in enumerate(secs):
        off = H(po) + dl
        size = H(so)
        pl = dec(d[off:off + size], seed)
        open('work/sec%d.bin' % k, 'wb').write(pl)
        print(k, hex(off), size, pl[:48])
