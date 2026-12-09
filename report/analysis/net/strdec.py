#!/usr/bin/env python
"""Decode the stage's small string-producing functions (static, pure computation).
Each function (decompiled with Ghidra into f_<addr>.c) copies N immediate bytes onto the stack and calls
FUN_1400092a8(buf, keybyte, N): key20 = chunk(FUN_140001118) ^ keybyte, then the same whiten+RC4(256, 20-byte key)+whiten
cipher as the body cipher (c2cfg.dec) is applied in place.
usage: python -I strdec.py <dir with f_*.c> [out.tsv]"""
import re, sys, glob, os, struct, importlib.util
here = os.path.dirname(os.path.abspath(__file__))
sp = importlib.util.spec_from_file_location('c2cfg', os.path.join(here, '..', 'c2cfg.py')); c = importlib.util.module_from_spec(sp); sp.loader.exec_module(c)

def dec_key(data, key):
    D = bytearray(data); c.whiten(D)
    S = list(range(256)); j = 0
    for i in range(256):
        j = (key[i % len(key)] + j + S[i]) & 255; S[i], S[j] = S[j], S[i]
    a = b = 0
    for n in range(len(D)):
        a = (a + 1) & 255; b = (b + S[a]) & 255; S[a], S[b] = S[b], S[a]
        D[n] ^= S[(S[a] + S[b]) & 255]
    c.whiten(D)
    return bytes(D)

# FUN_140001118: 20 bytes, each ^0x61 (only the first 0x14 are used)
CHUNK0 = bytes([0x61,0xfe,0x1d,0x4f,0x8d,0x45,0x34,200,200,199,0x83,0x9e,0x86,4,0x1b,99,0xa7,0x32,0x31,0x81])
CHUNK = bytes(b ^ 0x61 for b in CHUNK0)
SIZE = {'undefined1':1,'undefined2':2,'undefined4':4,'undefined8':8,'byte':1,'char':1,'short':2,'uint':4,'int':4,'ulonglong':8,'longlong':8}

def parse(src):
    decl = {}
    for m in re.finditer(r'^\s*(\w+) (local_(res)?([0-9a-f]+));', src, re.M):
        decl[m[2]] = (SIZE.get(m[1], 0), m[3] == 'res', int(m[4], 16))
    mem = {}
    for m in re.finditer(r'(local_(res)?([0-9a-f]+)) = (0x[0-9a-fA-F]+|\d+);', src):
        nm = m[1]
        if nm not in decl: continue
        sz, res, off = decl[nm]
        addr = off if res else -off
        if sz: mem[addr] = int(m[4], 0).to_bytes(8, 'little')[:sz]
    flat = bytearray(); base = min(mem) if mem else 0
    for a in sorted(mem):
        flat[a-base:a-base+len(mem[a])] = mem[a]
    return bytes(flat)

def run(d):
    out = []
    for f in sorted(glob.glob(os.path.join(d, 'f_*.c'))):
        s = open(f).read()
        m = re.search(r'FUN_1400092a8\(param_1,(0x[0-9a-fA-F]+|\d+),(0x[0-9a-fA-F]+|\d+)\);', s)
        if not m: continue
        k = int(m[1], 0); n = int(m[2], 0)
        raw = parse(s)[:n]
        if len(raw) != n: out.append((os.path.basename(f), 'PARSE-FAIL', raw.hex())); continue
        key = bytes(b ^ k for b in CHUNK)
        out.append((os.path.basename(f)[2:-2], dec_key(raw, key).decode('latin1'), raw.hex()))
    return out

if __name__ == '__main__':
    r = run(sys.argv[1])
    lines = ['%s\t%r\t%s' % x for x in r]
    print('\n'.join(lines))
    if len(sys.argv) > 2: open(sys.argv[2], 'w').write('\n'.join(lines))
