#!/usr/bin/env python
"""Static reconstruction of the aXUm stage C2 client (run 3).  Pure computation over files, nothing executed/loaded.
usage: python -I netdec.py <run-3 folder with flows-run3.jsonl> <out dir>
Produces: c2-table.tsv (64 domain/path pairs + the real C2), post-decoded.tsv/.txt (all 77 POSTs of 10.66.0.10 decrypted),
          get-decoded.txt (GET payload = 'PKT2:'+base64(67 B)), keys.txt (session keys read from the explorer dump)
Inputs: explorer_4960_manual_195200.dmp, flows-run3.jsonl, colorcpl_4b80000.decrypted2.bin (stage with all 30 wrapper bodies decrypted). Inputs are in the case archive, not published.."""
import sys, os, re, json, base64, hashlib, struct, importlib.util
here = os.path.dirname(os.path.abspath(__file__))
def load(name, path):
    sp = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(sp); sp.loader.exec_module(m); return m
sd = load('strdec', os.path.join(here, 'strdec.py')); md = load('minidump', os.path.join(here, 'minidump.py'))

def rc4(data, key):
    S = list(range(256)); j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 255; S[i], S[j] = S[j], S[i]
    i = j = 0; out = bytearray()
    for b in data:
        i = (i + 1) & 255; j = (j + S[i]) & 255; S[i], S[j] = S[j], S[i]; out.append(b ^ S[(S[i] + S[j]) & 255])
    return bytes(out)
def sha1_le(s):                      # entry key = SHA-1 state words dumped little-endian (FUN_140007268: copy of the context, not the digest)
    h = hashlib.sha1(s.encode()).digest(); return b''.join(h[i:i+4][::-1] for i in range(0, 20, 4))
def session_key(skey, ekey):         # local_170 in FUN_140006748: shared+0x48 decrypted with the entry key (whiten+RC4+whiten)
    return sd.dec_key(skey, ekey)
def seal(data, host, path, skey):    # RC4(RC4(data, entry key), session key); symmetric (XOR streams), used for both directions
    k = sha1_le(host + path); return rc4(rc4(data, k), session_key(skey, k))
def b64fix(b):                       # POST 'dat=' text uses + -> -, / -> _, = -> .  (FUN_1400080d8)
    return base64.b64decode(b.replace(b'-', b'+').replace(b'_', b'/').replace(b'.', b'=') + b'=' * (-len(b) % 4))

def domain_table(stage, ctx69c, key2f3e):
    rows = []
    tab = [l.split('\t') for l in open(os.path.join(here, 'dec_strings.tsv')) if l[:4] == '1400' and 0x140002498 <= int(l.split('\t')[0], 16) <= 0x140003fa8]
    return tab

if __name__ == '__main__':
    run, out = sys.argv[1], sys.argv[2]; os.makedirs(out, exist_ok=True)
    d = md.Dump(os.path.join(run, 'explorer_4960_manual_195200.dmp'))
    CTX1 = 0xfb24000 + 0x1ff1e                      # ctx of stage instance 1 (thread start fb37af2)
    SHARED = struct.unpack('<I', d.read(CTX1 + 0x420, 4))[0] + 0x2000
    skey = d.read(SHARED + 0x48, 20); u6f0 = struct.unpack('<I', d.read(SHARED + 0x6f0, 4))[0]
    k69c = d.read(CTX1 + 0x69c, 20)
    key2f3e = b''.join(struct.pack('<I', u6f0 ^ c) for c in (0x67a29a8a, 0x4c0141af, 0x53bcfb, 0x9a3849a9, 0x2d159175))
    open(os.path.join(out, 'keys.txt'), 'w').write('shared block %x\nsession key (shared+0x48) %s\nshared+0x6f0 %08x\nctx+0x69c %s\nkey ctx+0x2f3e %s\nname token ctx+0x764 %r\n' % (SHARED, skey.hex(), u6f0, k69c.hex(), key2f3e.hex(), d.read(CTX1 + 0x764, 9).split(b'\0')[0]))
    # -- domain / path table (FUN_140001878): layer 1 key = ctx+0x69c ^ idx, layer 2 key = ctx+0x2f3e (FUN_140007268)
    tab = [l.rstrip('\n').split('\t') for l in open(os.path.join(here, 'dec_strings.tsv')) if l[:4] == '1400' and 0x140002498 <= int(l.split('\t')[0], 16) <= 0x140003fa8]
    s = open(os.path.join(here, 'dec', 'f_140001878.c')).read()
    kk = [0] * 0x20
    for m in re.finditer(r'local_378\[(0x[0-9a-f]+|\d+)\] = (0x[0-9a-fA-F]+|\d+);', s): kk[int(m[1], 0)] = int(m[2], 0)
    tb = {int(m[1], 0): int(m[2], 0) for m in re.finditer(r'local_348\[(0x[0-9a-f]+|\d+)\] = (0x[0-9a-fA-F]+|\d+);', s)}
    L = []
    for i, (a, txt, _) in enumerate(tab, 1):
        t = eval(txt); raw = base64.b64decode(t + '=' * (-len(t) % 4))
        s1 = sd.dec_key(raw, bytes(b ^ i for b in k69c)); dom = sd.dec_key(s1, key2f3e).decode()
        path = sd.dec_key(bytes(tb.get(0x20 + i * 4 + j, 0) for j in range(4)), bytes(b ^ i for b in bytes(kk[:20]))).decode()
        L.append('%d\t0x%02x\t%s\t%s\twww.%s/%s/' % (i, i, a, dom, dom, path) and '%d\t0x%02x\t%s\twww.%s\t/%s/\t%s' % (i, i, a, dom, path, sha1_le('www.%s/%s/' % (dom, path)).hex()))
    # real C2 (slot 15): ctx+0x2f87
    for l in open(os.path.join(here, 'dec_strings.tsv')):
        if l.startswith('140009368'):
            raw = base64.b64decode(eval(l.split('\t')[1]) + '==')
            c1 = bytes(b ^ 0x6b for b in struct.pack('<5I', 0x4b896b99, 0x2a189839, 0x63fbc8c2, 0x566c9469, 0x7da003cd))
            c1 = b''.join(struct.pack('<I', struct.unpack('<I', c1[i:i+4])[0] ^ 0xf0fee928) for i in range(0, 20, 4))
            K1 = bytes(b ^ 0xb4 for b in c1); K2 = bytes(b ^ 0x98 for b in struct.pack('<5I', 0xbeb53601, 0x6a14f852, 0x6d533673, 0x40787b71, 0xcb8f8f))
            real = sd.dec_key(sd.dec_key(raw, K1), K2).decode()
    L.append('REAL\t-\t140009368\t%s\t(slot 15 replaces idx 0x36; path of idx 0x36)' % real)
    open(os.path.join(out, 'c2-table.tsv'), 'w').write('idx\thex\tstring-fn\tdomain\tpath\tentry-key(SHA1(host+path) LE words)\n' + '\n'.join(L) + '\n')
    # -- POST / GET decryption from flows
    fl = [json.loads(x) for x in open(os.path.join(run, 'flows-run3.jsonl'), encoding='utf-8')]
    P = []; 
    for f in fl:
        if f.get('kind') != 'request' or f['client'] != '10.66.0.10' or not re.match(r'/\w{4}/', f['path']): continue
        host, path = f['host_header'], re.match(r'(/\w{4}/)', f['path'])[1]
        if f['method'] == 'POST':
            body = base64.b64decode(f['req_body_b64']); m = re.match(rb'(\w+)=([A-Za-z0-9+/=]+)$', body)
            if not m: continue
            raw = base64.b64decode(m[2]); pt = seal(raw, host, path, skey)         # layer 2 (outer)
            mm = re.match(rb'dat=([A-Za-z0-9_.-]*)&un=([^&]*)&br=(\d+)$', pt)
            rec = seal(b64fix(mm[1]), host, path, skey)                            # layer 1 (inner): UTF-16LE report text
            P.append((f['ts'], host, path, m[1].decode(), len(body), len(raw), mm[2].decode(), mm[3].decode(), rec))
    with open(os.path.join(out, 'post-decoded.tsv'), 'w', encoding='utf-8') as w:
        w.write('ts\thost\tpath\tname\tbody_len\traw_len\tun\tbr\trecord_utf16(first 300 chars, CRLF escaped)\n')
        for r in P: w.write('\t'.join(map(str, r[:8])) + '\t' + r[8].decode('utf-16le', 'replace')[:300].replace('\r\n', '\\r\\n').replace('\t', '\\t') + '\n')
    G = []
    for f in fl:
        if f.get('kind') == 'request' and f['client'] == '10.66.0.10' and f['method'] == 'GET':
            m = re.match(r'(/\w{4}/)\?(?:\w+=[\w-]+&)?(\w{3,8})=([A-Za-z0-9+/=]+)(?:&\w+=[\w-]+)?$', f['path'])
            if m:
                G.append((f['ts'], f['host_header'], seal(base64.b64decode(m[3] + '=' * (-len(m[3]) % 4)), f['host_header'], m[1], skey)))
    with open(os.path.join(out, 'get-decoded.txt'), 'w') as w:
        for t, h, p in G: w.write('%s\t%s\t%s\n' % (t, h, p.decode('latin1')))
    print('posts', len(P), 'gets', len(G), 'distinct GET plaintexts', len(set(p for _, _, p in G)))
