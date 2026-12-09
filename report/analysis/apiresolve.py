"""Resolve the stage's API-hash constants to export names (pure computation: parses export tables of host
system DLLs as data, never loads them).  usage: python -I apiresolve.py <dir with decompiled f_*.c> [out.tsv]"""
import sys, os, re, glob, struct, importlib.util
here = os.path.dirname(os.path.abspath(__file__))
sp = importlib.util.spec_from_file_location('apihash', os.path.join(here, 'apihash.py')); ah = importlib.util.module_from_spec(sp); sp.loader.exec_module(ah)
DLLS = 'winsqlite3 ntdll kernel32 kernelbase user32 ws2_32 wininet winhttp advapi32 ole32 oleaut32 shell32 shlwapi crypt32 gdi32 mswsock dnsapi msvcrt urlmon sechost bcrypt secur32 rpcrt4 userenv psapi version wldap32 iphlpapi netapi32 ntmarshal win32u imm32 comctl32 comdlg32 msi cabinet wtsapi32 setupapi cfgmgr32 sspicli nsi winnsi bcryptprimitives ucrtbase wininet msctf uxtheme dwmapi'.split()
def exports(path):
    d = open(path, 'rb').read()
    pe = struct.unpack_from('<I', d, 0x3c)[0]
    nsec = struct.unpack_from('<H', d, pe + 6)[0]; osz = struct.unpack_from('<H', d, pe + 20)[0]
    opt = pe + 24; magic = struct.unpack_from('<H', d, opt)[0]
    dd = opt + (112 if magic == 0x20b else 96)
    rva, size = struct.unpack_from('<II', d, dd)
    secs = []
    so = opt + osz
    for i in range(nsec):
        vs, va, rs, ro = struct.unpack_from('<IIII', d, so + 40 * i + 8); secs.append((va, max(vs, rs), ro))
    def off(r):
        for va, sz, ro in secs:
            if va <= r < va + sz: return r - va + ro
    e = off(rva)
    if e is None: return []
    n = struct.unpack_from('<I', d, e + 24)[0]; names = off(struct.unpack_from('<I', d, e + 32)[0])
    out = []
    for i in range(n):
        no = off(struct.unpack_from('<I', d, names + 4 * i)[0]); end = d.index(b'\0', no); out.append(d[no:end].decode('ascii', 'replace'))
    return out
def table():
    t = {}
    for n in DLLS:
        p = r'C:\Windows\System32\%s.dll' % n
        if os.path.exists(p):
            try:
                for nm in exports(p): t.setdefault(ah.crc_name(nm), []).append(n + '!' + nm)
            except Exception as ex: pass
    return t
if __name__ == '__main__':
    T = table(); res = {}
    for f in glob.glob(os.path.join(sys.argv[1], 'f_*.c')):
        txt = open(f).read()
        for m in re.finditer(r'FUN_1400012f8\((0x[0-9a-fA-F]+)\)', txt):
            v = int(m[1], 16); res[(v, None)] = ah.decode_const(v)
        for m in re.finditer(r'FUN_1400013f8\((0x[0-9a-fA-F]+),(0x[0-9a-fA-F]+|\d+)\)', txt):
            v = int(m[1], 16); b = int(m[2], 0); res[(v, b)] = ah.decode_const(v, ah.key_13f8(b))
    lines = []
    for (v, b), crc in sorted(res.items()):
        lines.append('%08x\t%s\t%08x\t%s' % (v, '' if b is None else hex(b), crc, ','.join(T.get(crc, ['?']))[:120]))
    out = '\n'.join(lines); print(out)
    if len(sys.argv) > 2: open(sys.argv[2], 'w').write(out)
