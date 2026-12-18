import sys,traceback
from sym import *
from cfg import *
SP=("r0","sp"); DI=("r0","di"); MV="mov movabs movups movaps movdqu movdqa movq movd movsd movupd movapd movzx".split()
class St:
    def __init__(s): s.r={}; s.m={}; s.f=None
    def copy(s): t=St(); t.r=dict(s.r); t.m=dict(s.m); t.f=s.f; return t
def pick(x,y,o):
    if x==y or y is None: return x
    if x==o and y!=o and y[0]!="k": return y
    if y==o and x is not None and x[0]!="k": return x
    if x is None or (x[0]=="k" and y[0]!="k"): return y
    return x
def merge(a,b,o):
    t=St()
    for k in set(a.r).union(b.r): t.r[k]=pick(a.r.get(k),b.r.get(k),o.r.get(k))
    for k in set(a.m).union(b.m): t.m[k]=pick(a.m.get(k),b.m.get(k),o.m.get(k))
    return t
class Fn(Cfg):
    def gr(s,st,r):
        n,w,sh=reg(r); v=st.r.get(n,atom(("r0",n)))
        if sh: v=op("shr",v,("k",8))
        if w>=64: return v
        if v[0]=="k": return ("k",v[1]&((1<<w)-1))
        return v if width(v)<=w else op("trunc",v,("k",w))
    def sr(s,st,r,v):
        n,w,sh=reg(r)
        if w<64 and v[0]=="k": v=("k",v[1]&((1<<w)-1))
        elif w<64 and width(v)>w: v=op("trunc",v,("k",w))
        st.r[n]=v
    def addr(s,i,m,st):
        if m.base==X86_REG_RIP: return ("k",s.nx[i.address]+m.disp)
        e=("k",m.disp&M64)
        if m.base: e=add(e,s.gr(st,m.base))
        if m.index: e=add(e,mul(s.gr(st,m.index),m.scale))
        return e
    def ld(s,st,a,sz):
        c,t=parts(a)
        if a in st.m: return st.m[a]
        if SP in t: return atom(("stk",a))
        if a[0]=="k":
            if a[1] in N.ptr: return ("k",N.ptr[a[1]])
            b=N.at(a[1],sz) if sz<=8 else None
            if b: return ("k",int.from_bytes(b,"little"))
        if sz==4 and c>0x400000: return op("tab",a)
        return atom(("m",a,sz))
    def rd(s,i,o,st):
        if o.type==X86_OP_IMM: return ("k",o.imm&M64)
        if o.type==X86_OP_REG: return s.gr(st,o.reg)
        return s.ld(st,s.addr(i,o.mem,st),o.size)
    def wr(s,i,o,st,v,evs):
        if o.type==X86_OP_REG: return s.sr(st,o.reg,v)
        a=s.addr(i,o.mem,st)
        if o.size==16:
            for k in(0,8): st.m[add(a,("k",k))]=v if v[0]=="k" else atom(("m",add(v[2][0][0][1],("k",k)),8)) if v[0]=="l" and v[2][0][0][0]=="m" else atom(("u",i.address,k))
        else: st.m[a]=v
        if SP not in parts(a)[1]: evs.append(("store",a,v))
    def call(s,i,st,evs,t):
        di=st.r.get("di",atom(DI)); si=st.r.get("si",("k",0)); dx=st.r.get("dx",("k",0))
        nm=N.plt(t) if t is not None and t not in N.fde else None
        if t is not None and N.alloc.get(t)=="_rjem_sdallocx": evs.append(("free",di,si,dx))
        elif nm: evs.append(("ext",nm,di))
        elif t in DYT:
            s.n+=1; evs.append(("tree",s.ld(st,add(si,("k",16)),8),t,s.n))
            for k,c in((0,"N"),(8,"H"),(16,"I")): st.m[add(di,("k",k))]=atom((c,s.n))
        elif t is None: evs.append(("icall",s.rd(i,i.operands[0],st),di))
        else: evs.append(("call",t,di,si))
        for r in("ax","cx","dx","si","di","8","9","10","11"): st.r[r]=atom(("c%x"%(i.address-s.va),r))
    def cond(s,st,c):
        if st.f is None: return atom(("fl",0))
        o,x,y,w=st.f
        if x[0]=="k" and y[0]=="k": return ("k",int(cc(c,o,x[1],y[1],w)))
        return ("op","cc",(("k",c),("k",o),x,y,("k",w)))
    def step(s,a,st,evs):
        i=s.I[a]; m=i.mnemonic; O=i.operands
        if m in("nop","endbr64"): return
        if m in("push","pop"): st.r["sp"]=add(st.r.get("sp",atom(SP)),("k",8 if m=="pop" else M64-7)); return
        rd=lambda k:s.rd(i,O[k],st); wr=lambda v:s.wr(i,O[0],st,v,evs); w=O[0].size*8 if O else 64
        if m[:5]=="lock ": evs.append(("lock",m[5:],s.addr(i,O[0].mem,st))); z=atom(("lk",a)); st.f=(1,z,z,64)
        elif m in MV: wr(rd(1))
        elif m in("movsxd","movsx"): v=rd(1); wr(v if v[:2]==("op","tab") else op("sext",v,("k",O[1].size*8)))
        elif m=="lea": s.sr(st,O[0].reg,s.addr(i,O[1].mem,st))
        elif m in("add","sub","inc","dec"):
            x=rd(0); y=rd(1) if len(O)>1 else ("k",1); k=m in("sub","dec"); st.f=(0 if k else 2,x,y,w); wr(add(x,y,-1 if k else 1))
        elif m=="neg": x=rd(0); st.f=(0,("k",0),x,w); wr(mul(x,M64))
        elif m=="not": wr(op("not",rd(0)))
        elif m in("cmp","test"): st.f=(0 if m=="cmp" else 1,rd(0),rd(1),w)
        elif m in("xorps","pxor","xorpd"): s.sr(st,O[0].reg,("k",0))
        elif m in("and","or","xor","shl","shr","sar"):
            x=rd(0); y=rd(1) if len(O)>1 else ("k",1)
            v=("k",0) if m=="xor" and x==y else mul(x,1<<(y[1]&63)) if m=="shl" and y[0]=="k" else op(m,x,y); st.f=(1,v,v,w); wr(v)
        elif m=="imul" and len(O)>1:
            x=rd(len(O)-2); y=rd(len(O)-1); wr(mul(x,y[1]) if y[0]=="k" else mul(y,x[1]) if x[0]=="k" else atom(("u",a,0)))
        elif m[:4]=="cmov":
            c=s.cond(st,m[4:]); x,y=rd(1),rd(0); wr(x if c==("k",1) else y if c==("k",0) else ("op","if",(c,x,y)))
        elif m[:3]=="set": wr(s.cond(st,m[3:]))
        elif m=="call": v=rd(0); s.call(i,st,evs,v[1] if v[0]=="k" else None)
        else:
            evs.append(("?",m+" "+i.op_str))
            if O and O[0].type==X86_OP_REG: s.sr(st,O[0].reg,atom(("u",a,0)))
    def run(s,a,stop,st,doms,seen):
        out=[]
        while a!=stop and a!="E":
            if a in seen: return out+[("loop",a-s.va)],None
            i=s.I[a]; m=i.mnemonic; su=s.succ[a]
            if a in s.heads: seen=seen.union({a})
            if m=="jmp" and a not in s.tabs:
                if su: a=su[0]; continue
                v=s.rd(i,i.operands[0],st); s.call(i,st,out,v[1] if v[0]=="k" else None); return out,None
            if m=="ret": return out,None
            if m=="ud2": return out+[("ud2",)],None
            if m[0]=="j":
                t=s.rd(i,i.operands[0],st) if m=="jmp" else s.cond(st,m[1:])
                go=lambda r:r if m=="jmp" else i.operands[0].imm if r else s.nx[a]
                if t[0]=="k": a=go(t[1]); continue
                ats=atoms(t); sides={}; x=None
                if len(ats)==1:
                    x=next(iter(ats))
                    for v in doms.get(x) or dom(x) or []: sides.setdefault(go(ev(t,{x:v})),[]).append(v)
                if not sides: x=None; sides={d:None for d in su}
                if len(sides)==1: a=next(iter(sides)); continue
                pd=s.pd.get(a,"E"); res=[]; sts=[]; old=st
                for d,vs in sides.items():
                    if d==pd: res.append((vs,[])); sts.append(st.copy()); continue
                    dd=dict(doms)
                    if x: dd[x]=vs
                    if d not in s.I: res.append((vs,[("bad",)])); continue
                    o,ns=s.run(d,pd,st.copy(),dd,seen); res.append((vs,o))
                    if ns is not None: sts.append(ns)
                out.append(("sw",x,res))
                if not sts or pd=="E": return out,None
                st=sts[0]
                for y in sts[1:]: st=merge(st,y,old)
                a=pd; continue
            s.step(a,st,out)
            if not su: return out,None
            a=s.nx[a]
        return out,st
    def go(s): return s.run(s.va,"E",St(),{},frozenset())[0]
def rng(v):
    if v is None: return "?"
    f=lambda x: "M+%d"%(x-MIN) if MIN<=x<MIN+48 else str(x) if x<256 else "big"
    return "else" if len(v)>6 else ",".join(map(f,v))
def pr(evs,ind=0):
    for e in evs:
        p=" "*ind
        if e[0]=="free": print(p+"free",show(e[1]),"size",show(e[2]),"" if e[3]==("k",0) else "fl "+show(e[3]))
        elif e[0]=="tree": print(p+"tree#%d"%e[3],show(e[1]),"dying %x"%e[2])
        elif e[0]=="call": print(p+"call %x[%d]"%(e[1],N.fde.get(e[1],e[1])-e[1]),show(e[2]))
        elif e[0]=="sw":
            print(p+"switch",show(atom(e[1])) if e[1] else "?")
            for v,o in e[2]:
                if o: print(p+"["+rng(v)+"]"); pr(o,ind+1)
                elif len(e[2])>2 and v and len(v)<=6: print(p+"["+rng(v)+"] -")
        elif e[0]=="loop": print(p+"loop")
        else: print(p+" ".join(show(x) if isinstance(x,tuple) else str(x) for x in e))
if __name__=="__main__":
    for x in sys.argv[1:]:
        va=int(x,16); F=Fn(va); print("==",x,F.end-va)
        try: pr(F.go())
        except Exception: print(traceback.format_exc()[-600:])
