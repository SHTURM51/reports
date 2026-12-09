"""Wrap a raw stage blob as minimal PE64 (ImageBase 0x140000000, section .stage RVA 0x1000 = blob offset 0).
usage: python -I wrap_pe.py <blob> <out_pe>"""
import struct, sys
def wrap(src, dst, entry=0):
    b = open(src, "rb").read(); al = lambda x, a: (x + a - 1) // a * a
    raw = al(len(b), 0x200); vs = len(b); img = 0x1000 + al(vs, 0x1000)
    dos = b"MZ" + b"\0" * 58 + struct.pack("<I", 0x40)
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
    opt = struct.pack("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", 0x20b, 14, 0, raw, 0, 0, 0x1000 + entry, 0x1000, 0x140000000, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, img, 0x200, 0, 2, 0x8160, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16) + b"\0" * 128
    sec = b".stage\0\0" + struct.pack("<IIIIIIHHI", vs, 0x1000, raw, 0x200, 0, 0, 0, 0, 0xE0000060)
    hdr = (dos + b"PE\0\0" + coff + opt + sec).ljust(0x200, b"\0")
    open(dst, "wb").write(hdr + b.ljust(raw, b"\0"))
if __name__ == "__main__":
    wrap(sys.argv[1], sys.argv[2])
