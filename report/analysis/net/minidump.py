"""Minimal MINIDUMP reader (Memory64 list, MemoryInfo, modules, threads+ThreadInfo, thread context). Static; never loads anything."""
import struct,sys,math,collections
class Dump:
    def __init__(s,path):
        s.path=path;s.f=open(path,'rb');f=s.f
        sig,ver,ns,rva=struct.unpack("<IIII",f.read(16));assert sig==0x504d444d
        f.seek(rva);s.dirs={}
        for _ in range(ns):
            t,sz,r=struct.unpack("<III",f.read(12));s.dirs[t]=(sz,r)
        sz,r=s.dirs[9];f.seek(r);n,base=struct.unpack("<QQ",f.read(16))
        ents=[struct.unpack("<QQ",f.read(16)) for _ in range(n)]
        off=base;s.mem=[]
        for va,size in ents:s.mem.append((va,size,off));off+=size
        sz,r=s.dirs[16];f.seek(r);hs,es,n=struct.unpack("<IIQ",f.read(16))
        s.info=[]
        for _ in range(n):
            b=f.read(es);ba,ab,ap,_,rs,st,pr,ty,_=struct.unpack("<QQIIQIIII",b[:48]);s.info.append((ba,ab,ap,rs,st,pr,ty))
        s.mods=[]
        if 4 in s.dirs:
            sz,r=s.dirs[4];f.seek(r);n,=struct.unpack("<I",f.read(4))
            for _ in range(n):
                b=f.read(108);bs,size,_,_=struct.unpack("<QIII",b[:20]);nr,=struct.unpack("<I",b[20:24])
                p=f.tell();f.seek(nr);l,=struct.unpack("<I",f.read(4));nm=f.read(l).decode("utf-16le");f.seek(p);s.mods.append((bs,size,nm))
        s.threads=[]
        if 3 in s.dirs:
            sz,r=s.dirs[3];f.seek(r);n,=struct.unpack("<I",f.read(4))
            for _ in range(n):
                b=f.read(48);tid,susp,pc,pri,teb,stk_va,stk_sz,ctx_sz,ctx_rva=struct.unpack("<IIIIQQIIII",b[:48]) if False else (None,)*9
                tid,susp,pc,pri,teb=struct.unpack("<IIIIQ",b[:24]);stk_va,stk_sz,stk_rva,ctx_sz,ctx_rva=struct.unpack("<QIIII",b[24:48])
                s.threads.append(dict(tid=tid,teb=teb,stack=stk_va,stksz=stk_sz,ctxsz=ctx_sz,ctxrva=ctx_rva))
        s.tinfo={}
        if 17 in s.dirs:
            sz,r=s.dirs[17];f.seek(r);hs,es,n=struct.unpack("<III",f.read(12))
            for _ in range(n):
                b=f.read(es);tid,dw,ec,ct,et,kt,ut=struct.unpack("<IIIQQQQ",b[:48]) if False else (0,)*7
                tid,dumpflags,dumperr,exitst=struct.unpack("<IIII",b[:16]);ct,et,kt,ut,sa,aff=struct.unpack("<QQQQQQ",b[16:64])
                s.tinfo[tid]=dict(start=sa,aff=aff,dumpflags=dumpflags)
        s.rva=None
    def read(s,va,n):
        out=b''
        while n>0:
            for v,sz,off in s.mem:
                if v<=va<v+sz:
                    k=min(n,v+sz-va);s.f.seek(off+va-v);out+=s.f.read(k);va+=k;n-=k;break
            else:
                out+=b'\0'*n;break  # unmapped
        return out
    def find_region(s,va):
        for v,sz,off in s.mem:
            if v<=va<v+sz:return (v,sz,off)
    def ctx(s,th):
        s.f.seek(th['ctxrva']);return s.f.read(th['ctxsz'])
def ent(b):
    if not b:return 0
    c=collections.Counter(b);n=len(b);return -sum(x/n*math.log2(x/n) for x in c.values())
PROT={0x10:"X",0x20:"RX",0x40:"RWX",0x80:"WCX",0x01:"-",0x02:"R",0x04:"RW",0x08:"WC",0:"0"}
TYPE={0x20000:"PRIV",0x40000:"MAP",0x1000000:"IMG",0:"-"}
