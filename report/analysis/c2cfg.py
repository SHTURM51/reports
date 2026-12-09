#!/usr/bin/env python
"""Static decryption of the aXUm stage's encrypted-at-rest functions (pure computation, nothing executed).

usage: python -I c2cfg.py <carved stage blob> [out_decrypted_blob]

Scheme (reversed from wrapper FUN_140001538 / cipher FUN_140004538 in Ghidra, see c2-protocol.md):
  * each wrapped function body sits between two 6-byte plaintext markers in .text;
  * marker plaintext + body are protected with the same 20-byte key:
        key  = C20 xor (seed repeated per dword),  seed = wrapper_const ^ ctx_field ^ 0x6dc57eb0
  * cipher = pre-whiten (running subtract from the end, then running subtract from the front)
             -> RC4 -> same whitening again (decrypt mode, 'S' flag clear).
  * ctx_field values (+4,+8,+0xc,+0x10,...) are build-time constants recovered by brute force
    (2^32 per field; marker must reappear in the code).
"""
import struct, sys

C20 = struct.pack('<5I', 0xe392dc7c, 0x91c321c2, 0xd0be7939, 0x1522e029, 0x695d0d45)

def key_for(seed):
    return bytes(C20[i] ^ ((seed >> (8 * (i & 3))) & 255) for i in range(20))

def whiten(D):
    n = len(D)
    for p in range(n - 1, 0, -1):
        D[p - 1] = (D[p - 1] - D[p]) & 255
    for i in range(1, n):
        D[i - 1] = (D[i - 1] - D[i]) & 255

def dec(data, seed):
    key = key_for(seed)
    D = bytearray(data); whiten(D)
    S = list(range(256)); j = 0
    for i in range(256):
        j = (key[i % 20] + j + S[i]) & 255
        S[i], S[j] = S[j], S[i]
    a = b = 0
    for n in range(len(D)):
        a = (a + 1) & 255; b = (b + S[a]) & 255
        S[a], S[b] = S[b], S[a]
        D[n] ^= S[(S[a] + S[b]) & 255]
    whiten(D)
    return bytes(D)

def seed_of(cw, ctx):
    return (cw ^ ctx ^ 0x6dc57eb0) & 0xffffffff

def mk(l3c, l3a, l1c, l1b, l19, l18):
    """returns (end-marker ciphertext, begin-marker ciphertext) from the wrapper's stack constants"""
    return struct.pack('<HI', l3c, l3a), struct.pack('<BHBH', l1c, l1b, l19, l18)

CTX = {
 0x1400116c8: 0x264721e6,
 0x140011748: 0xb343d554,
 0x1400117f8: 0x4add6050,
 0x1400118a8: 0x37908b65,
 0x140011948: 0x9dcd9604,
 0x1400119c8: 0x2b605af8,
 0x140011a68: 0x889ed780,
 0x140011b18: 0x21350b62,
 0x140011bd8: 0xb90cf780,
 0x140011c78: 0xa1a2c163,
 0x140011d48: 0x49644ee8,
 0x140011de8: 0x10a658ea,
 0x140011f68: 0x8e0cfa00,
 0x140012018: 0xed734c80,
 0x1400120c8: 0x774e57ed,
 0x140012168: 0x823da774,
 0x1400121d8: 0x4b7b3fec,
 0x1400122e8: 0x3f474f1d,
 0x140012398: 0x1965dbac,
 0x140012448: 0x394ccf02,
 0x140012508: 0x981957e4,
 0x1400125b8: 0x06c42888,
 0x1400126d8: 0x2d2e49bc,
 0x140012748: 0xe4a64d4b,
}

# wrapper Ghidra addr -> (const, 0, l3c,l3a,l1c,l1b,l19,l18)  [all 24 wrappers; ctx dword = value the wrapper reads from its caller frame]
W = {
 0x1400116c8: (0x12d2832, 0, 0x8153, 0xdd2e1926, 0x6d, 0xd027, 0x55, 0x66d1),
 0x140011748: (0x938d02fe, 0, 0x4349, 0x3be72643, 0x40, 0xfc35, 0x3d, 0xbef6),
 0x1400117f8: (0x3a139ce0, 0, 0x9fe1, 0xda058f30, 0x57, 0x8cf7, 0x3, 0xafc5),
 0x1400118a8: (0x7db1ca9, 0, 0x5843, 0x3da9f1e5, 0xa5, 0x2691, 0x4b, 0x6e1a),
 0x140011948: (0x54fa31ed, 0, 0x9319, 0x73b6af75, 0x61, 0x64ae, 0x27, 0x2dcc),
 0x1400119c8: (0x50660b68, 0, 0xa1e7, 0x1476dedf, 0x36, 0xdd0d, 0x88, 0xa5a8),
 0x140011a68: (0xf0337808, 0, 0x3b33, 0x1612333c, 0x11, 0x1739, 0x50, 0x964d),
 0x140011b18: (0x4b88f859, 0, 0x826a, 0x79d82afe, 0xce, 0xce58, 0xa5, 0x5cdc),
 0x140011bd8: (0xaeac5484, 0, 0xb75c, 0x8920febf, 0x7c, 0xf852, 0x31, 0x2326),
 0x140011c78: (0x8c996a33, 0, 0xaf9a, 0xefcd4391, 0x49, 0x9be8, 0xe2, 0xd965),
 0x140011d48: (0xa7a6e1f4, 0, 0x8feb, 0xac5d58d7, 0xd9, 0xebf3, 0xf7, 0xe224),
 0x140011de8: (0xaa747012, 0, 0x28db, 0x43d0f8b7, 0x17, 0xf348, 0x10, 0x9c52),
 0x140011f68: (0x8102e8d4, 0, 0xe8be, 0x489a45d3, 0x56, 0xa98d, 0xc9, 0xfb87),
 0x140012018: (0x4b4ca53, 0, 0xc72f, 0x71603f12, 0x63, 0x2eed, 0x79, 0x7f9f),
 0x1400120c8: (0x5386e5fd, 0, 0xef8, 0xe1207e9e, 0x6c, 0x4714, 0x64, 0xcc3a),
 0x140012168: (0x43d78104, 0, 0x46e8, 0x3c4ed375, 0x57, 0x6d07, 0x67, 0xe097),
 0x1400121d8: (0x5dd7254, 0, 0x9cea, 0xe241321f, 0xe2, 0x6896, 0xde, 0xe56d),
 0x1400122e8: (0x4aee15bd, 0, 0xc881, 0x11f6c6c2, 0x5e, 0x9085, 0x17, 0x995),
 0x140012398: (0xfb611f1a, 0, 0x72aa, 0xbe856db2, 0xeb, 0x5ffb, 0x80, 0x22e5),
 0x140012448: (0x59daa872, 0, 0x68f7, 0xe36f5fb0, 0x2e, 0x8337, 0xd0, 0x47b2),
 0x140012508: (0x90e4eef8, 0, 0x497e, 0x47437553, 0xaf, 0x68bd, 0x13, 0xf1b),
 0x1400125b8: (0x4bbd5ae9, 0, 0x72fd, 0xb87bc772, 0x90, 0xdd27, 0x5e, 0x2d87),
 0x1400126d8: (0x64dcbaec, 0, 0x212a, 0xecff43cf, 0xd8, 0xdde4, 0xc5, 0x3729),
 0x140012748: (0xc969db7c, 0, 0xff1a, 0x8a008ead, 0x55, 0x129d, 0xca, 0xd4e4),
}

def run(blob, wrappers=W, ctx=CTX, textlen=0x13c80, nop=True):
    out = bytearray(blob); report = []
    for addr, (cw, f, *r) in wrappers.items():
        if addr not in ctx:
            report.append((addr, 'ctx unknown')); continue
        seed = seed_of(cw, ctx[addr])
        m_end, m_beg = mk(*r)
        b = dec(m_beg, seed); e = dec(m_end, seed)
        pb = blob.find(b, 0, textlen)
        if pb < 0:
            report.append((addr, 'begin marker %s not found' % b.hex())); continue
        start = pb + 6
        pe = blob.find(e, start + 4, textlen)
        if pe < 0:
            report.append((addr, 'end marker %s not found' % e.hex())); continue
        body = dec(blob[start:pe], seed)
        out[start:pe] = body
        if nop:
            out[pb:pb + 6] = b'\x90' * 6; out[pe:pe + 6] = b'\x90' * 6
        report.append((addr, 'ok body blob+0x%x..0x%x (%d bytes) seed=%08x' % (start, pe, pe - start, seed)))
    return bytes(out), report

if __name__ == '__main__':
    blob = open(sys.argv[1], 'rb').read()
    out, rep = run(blob)
    for a, s in rep: print('%x %s' % (a, s))
    if len(sys.argv) > 2: open(sys.argv[2], 'wb').write(out)
