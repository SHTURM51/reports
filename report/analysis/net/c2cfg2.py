#!/usr/bin/env python
"""Second pass over the aXUm stage: decrypts the 6 additional wrapped bodies that c2cfg.py did not know about
(wrappers FUN_140011598/140011648/140011e58/140011ec8/140012248/140012658, found in Ghidra after force-disassembling
the gaps of the decrypted stage). Pure computation, nothing executed.
usage: python -I net/c2cfg2.py <stage blob, already passed through c2cfg.py> <out blob> """
import sys, importlib.util, os
here = os.path.dirname(os.path.abspath(__file__))
sp = importlib.util.spec_from_file_location('c2cfg', os.path.join(here, '..', 'c2cfg.py')); c = importlib.util.module_from_spec(sp); sp.loader.exec_module(c)
# addr: (wrapper const, 0, l3c, l3a, l1c, l1b, l19, l18) from the wrapper's stack setup (decompiler: uStack_80, _3c, _3a, _1c, _1b, _19, _18)
W2 = {
 0x140011598: (0x6a813447, 0, 0x6e96, 0x50367e0f, 0xb3, 0xfa48, 0xd0, 0x6d3b),
 0x140011648: (0x92301eb0, 0, 0x41c6, 0x30e12da5, 0xba, 0x3b93, 0x69, 0xff75),
 0x140011e58: (0xdf1fa074, 0, 0x6b16, 0xb9356bf6, 0xf4, 0x9a4c, 0x1b, 0x4566),
 0x140011ec8: (0x7e65b054, 0, 0x7c7f, 0x57f6f055, 0x53, 0x4078, 0xe7, 0x66f1),
 0x140012248: (0xc26c9e5c, 0, 0xa16b, 0x9301db1c, 0xc1, 0x41be, 0x74, 0x79fd),
 0x140012658: (0x54b2f460, 0, 0x1967, 0x27419054, 0xa8, 0x9990, 0x8a, 0xb66a),
}
# ctx dword = first dword the wrapper reads from its caller's struct (constants found in the callers' decompilation)
CTX2 = {
 0x140011598: 0x5ee1ec5c,   # FUN_140004718/140004868 (auStack_38[1] / uStack_34)
 0x140011648: 0x820d6c48,   # FUN_14000b848 auStack_38[0]
 0x140011e58: 0x2a2997cc,   # FUN_140004868 auStackX_8[0]
 0x140012658: 0xdbd89f80,   # FUN_140006148 uStackX_c
 0x140011ec8: 0x80bc3ecc,   # FUN_140008ce8/8d18 local_1c (param_4+0x1c)
 0x140012248: 0x3ad98294,   # FUN_140005f08 local_90 (param_3+0x18)
}
if __name__ == '__main__':
    blob = open(sys.argv[1], 'rb').read()
    out, rep = c.run(blob, W2, CTX2)
    for a, s in rep: print('%x %s' % (a, s))
    if len(sys.argv) > 2: open(sys.argv[2], 'wb').write(out)
