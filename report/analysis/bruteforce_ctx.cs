using System;
using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;
class P {
  static readonly byte[] C20 = MakeC20();
  static byte[] MakeC20(){ uint[] u={0xe392dc7c,0x91c321c2,0xd0be7939,0x1522e029,0x695d0d45}; var b=new byte[20]; for(int i=0;i<5;i++) BitConverter.GetBytes(u[i]).CopyTo(b,i*4); return b; }
  public static byte[] Dec(byte[] data, uint seed){
    var key=new byte[20]; var sb=BitConverter.GetBytes(seed);
    for(int i=0;i<20;i++) key[i]=(byte)(C20[i]^sb[i&3]);
    var D=(byte[])data.Clone(); int N=D.Length;
    Whiten(D); 
    var S=new byte[256]; for(int i=0;i<256;i++) S[i]=(byte)i;
    int j=0; for(int i=0;i<256;i++){ j=(key[i%20]+j+S[i])&255; (S[i],S[j])=(S[j],S[i]); }
    int a=0,b=0; for(int n=0;n<N;n++){ a=(a+1)&255; b=(b+S[a])&255; (S[a],S[b])=(S[b],S[a]); D[n]^=S[(S[a]+S[b])&255]; }
    Whiten(D); return D;
  }
  static void Whiten(byte[] D){ int N=D.Length;
    for(int p=N-1;p>=1;p--) D[p-1]=(byte)(D[p-1]-D[p]);
    for(int i=1;i<N;i++) D[i-1]=(byte)(D[i-1]-D[i]); }
  static void Main(string[] args){
    string mode=args[0];
    if(mode=="dec"){ // dec <hexdata> <seedhex>
      var d=Convert.FromHexString(args[1]); Console.WriteLine(Convert.ToHexString(Dec(d,Convert.ToUInt32(args[2],16)))); return; }
    var code=File.ReadAllBytes(args[1]); int lim=0x13c80;
    var set=new HashSet<ulong>(); var bits=new ulong[1<<20];
    for(int i=0;i+6<=lim;i++){ ulong v=0; for(int k=0;k<6;k++) v|=(ulong)code[i+k]<<(8*k); set.Add(v); ulong h=(v*0x9E3779B97F4A7C15UL)>>38; bits[h>>6]|=1UL<<(int)(h&63); }
    var cts=args[2].Split(','); var cta=new byte[cts.Length][]; for(int q=0;q<cts.Length;q++) cta[q]=Convert.FromHexString(cts[q]);
    uint from=Convert.ToUInt32(args[3]), to=args.Length>4?Convert.ToUInt32(args[4]):0xFFFFFFFF; 
    long hits=0;
    Parallel.For(0,256,hi=>{
      var D=new byte[6]; var key=new byte[20]; var S=new byte[256]; var S2=new byte[256];
      for(uint lo=0;lo<(1u<<24);lo++){
        uint seed=((uint)hi<<24)|lo; if(seed<from||seed>to) continue;
        key[0]=(byte)(C20[0]^seed);key[1]=(byte)(C20[1]^(seed>>8));key[2]=(byte)(C20[2]^(seed>>16));key[3]=(byte)(C20[3]^(seed>>24));
        for(int i=4;i<20;i++) key[i]=(byte)(C20[i]^key[i&3]^C20[i&3]);
        // above: key[i]=C20[i]^sb[i&3], sb[i&3]=key[i&3]^C20[i&3]
        for(int i=0;i<256;i++) S[i]=(byte)i;
        int j=0; for(int i=0;i<256;i++){ j=(key[i%20]+j+S[i])&255; byte t=S[i];S[i]=S[j];S[j]=t; }
        for(int q=0;q<cta.Length;q++){
        var ct=cta[q]; Array.Copy(S,S2,256);
        for(int i=0;i<6;i++) D[i]=ct[i];
        for(int p=5;p>=1;p--) D[p-1]=(byte)(D[p-1]-D[p]);
        for(int i=1;i<6;i++) D[i-1]=(byte)(D[i-1]-D[i]);
        int a=0,b=0; for(int n=0;n<6;n++){ a=(a+1)&255; b=(b+S2[a])&255; byte t=S2[a];S2[a]=S2[b];S2[b]=t; D[n]^=S2[(S2[a]+S2[b])&255]; }
        for(int p=5;p>=1;p--) D[p-1]=(byte)(D[p-1]-D[p]);
        for(int i=1;i<6;i++) D[i-1]=(byte)(D[i-1]-D[i]);
        ulong v=0; for(int k=0;k<6;k++) v|=(ulong)D[k]<<(8*k);
        ulong h=(v*0x9E3779B97F4A7C15UL)>>38;
        if((bits[h>>6]>>(int)(h&63)&1)!=0 && set.Contains(v)){ Console.WriteLine($"HIT target={q} seed={seed:x8} marker={Convert.ToHexString(D)}"); System.Threading.Interlocked.Increment(ref hits);} 
        }
      }
    });
    Console.WriteLine("done hits="+hits);
  }
}
