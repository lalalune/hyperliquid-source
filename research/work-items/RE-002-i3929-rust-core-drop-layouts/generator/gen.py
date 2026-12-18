import itertools
from fold import *
class No(Exception): pass
def rel(a,B):
    d=add(a,B,-1)
    if d[0]!="k" or d[1]>1<<20: raise No("base "+show(a)[:40]+" vs "+show(B)[:30])
    return d[1]
def pad(n,al=8): return "[u64; %d]"%(n//8) if n%8==0 and al==8 else "[u32; %d]"%(n//4) if n%4==0 and al>=4 else "[u8; %d]"%n
class Gen:
    def uq(s,t):
        s.n+=1; s.decl.append("pub struct S%d(pub %s);"%(s.n,t)); return "S%d"%s.n
    def __init__(s): s.keep=[]; s.decl=[]; s.cache={}; s.n=0; s.kids={}; s.calls=set()
    def struct(s,fs,total=None,attr="repr(C)"):
        """fs: (offset, type, size) in drop order"""
        off=0; o=[]; asc=[f[0] for f in fs]==sorted(f[0] for f in fs)
        if not asc and attr:
            z=sum(f[2] for f in fs); o=[f[1] for f in fs]; end=max(f[0]+f[2] for f in fs); t=total or (end+7)//8*8
            if t<z: raise No("order")
            if t>z: o.append(pad(t-z))
            k=(tuple(o),"")
            if k not in s.cache: s.n+=1; s.cache[k]="S%d"%s.n; s.decl.append("pub struct S%d(%s);"%(s.n,", ".join("pub "+x for x in o)))
            return s.cache[k],t
        for a,t,z in fs:
            if a<off: raise No("overlap")
            if a>off: o.append(pad(a-off))
            o.append(t); off=a+z
        if total is not None:
            if total<off: raise No("too big %x<%x"%(total,off))
            if total>off: o.append(pad(total-off)); off=total
        if len(o)==1 and fs: return o[0],off
        k=(tuple(o),attr)
        if k not in s.cache:
            s.n+=1; s.cache[k]="S%d"%s.n; s.decl.append("%%[%s] pub struct S%d(%s);"%(attr,s.n,", ".join("pub "+x for x in o)))
        return s.cache[k],off
    def tree(s,e,dep,mode):
        """BTreeMap type of a Tree event"""
        L=leafsz(e[2])
        if len(L)!=1: raise No("node sizes")
        n=L[0]-96-12; body=e[3]
        if body is None: raise No("tree body")
        out=[]
        N1=None
        if not body:
            for al in (8,4,1):
                for q in range(n//11,n//11-2,-1):
                    if q>=0 and (8+11*q+(0 if al==1 else 0)+4+7)//8*8==L[0]-96: out.append(q)
            return [("free",q) for q in dict.fromkeys(out)]
        strides={}; bases={}
        for a in s.addrs(body):
            c,t=parts(a); i=[(x,k) for x,k in t.items() if x[0]=="I"]
            if i: strides.setdefault(i[0][1],[]).append(c); bases[i[0][1]]=lin(0,{x:k for x,k in t.items() if x[0] in("I","N")})
        def at(S,b):
            B=add(bases[S],("k",b)); ev=[q for q in body if any(a in strides[S] and add(bases[S],("k",a)) in s.addrs([q]) for a in strides[S])]
            ty,z=s.struct(s.fields(ev,B,dep+1,mode),S); return ty
        offs=sorted(strides)
        for q in range(n//11,n//11-2,-1):
            if (8+11*q+4+7)//8*8!=L[0]-96: continue
            if len(strides)==2:
                S,T=offs
                if S+T!=q: continue
                for x,y in ((S,T),(T,S)):
                    for p in (0,8):
                        for r in (p+11*x,p+11*x+8,(p+11*x+7)//8*8):
                            try: X,Y=at(x,p),at(y,r)
                            except No: continue
                            out+=[(X,Y),(Y,X)]
            elif len(strides)==1:
                S=offs[0]; O=q-S
                if O<0: continue
                for b in dict.fromkeys((8,(8+11*O+7)//8*8,8+11*O,0,11*O,(11*O+7)//8*8)):
                    if all(0<=x-b<S for x in strides[S]):
                        try: ty=at(S,b)
                        except No as x: continue
                        out+=[(ty,pad(O)),(pad(O),ty)]
        S=0
        if not out: raise No("tree split q=%x %r"%(n//11,{"%x"%k:["%x"%x for x in v] for k,v in strides.items()}))
        return list(dict.fromkeys(out))
    def addrs(s,evs):
        r=[]
        for e in evs:
            if e[0] in("Vec","Tree"): r.append(e[1])
            elif e[0]=="opt": r+=[e[1]]+s.addrs(e[3])
            elif e[0]=="sw":
                if e[1] and e[1][0]=="m": r.append(e[1][1])
                for v,q in e[2]: r+=s.addrs(q)
            elif e[0]=="call": r.append(e[2])
        return r
    def child(s,t,dep,mode):
        k=(t,mode)
        if k in s.kids: return s.kids[k]
        s.kids[k]=("Stub<0x%x>"%t,8)
        try:
            if dep>6: raise No("deep")
            f=s.fields(fold(Fn(t).go()),atom(DI),dep+1,mode); ty,z=s.struct(f)
        except (No,KeyError,TypeError,IndexError,ValueError) as ex: ty,z="Stub<0x%x>"%t,8; s.calls.add((t,str(ex)[:60]))
        s.kids[k]=(("Call<%s>"%ty if mode=="C" else ty),z); return s.kids[k]
    def mapty(s,o,E,small,large,dep,mode):
        T=[q for q in large if q[0]!="loop"]
        if len(T)!=1: raise No("map large")
        T=T[0]; wrap="%s"
        if T[0]=="call":
            f=fold(Fn(T[1]).go())
            if len(f)!=1 or f[0][0]!="Tree" or parts(f[0][1])!=parts(atom(DI)): raise No("map callee %x"%T[1])
            inner=f[0]; called=True
        elif T[0]=="Tree": inner=T; called=False
        else: raise No("map large kind "+T[0])
        c=s.tree(inner,dep,mode); p=s.pick
        if c[0][0]=="free":
            q=[x[1] for x in c if x[1]<=E]
            if not q: raise No("map sizes E=%x"%E)
            q=E if E in q else q[0]; K=E-8 if E>8 else 0
            if q==E: kv=(("u64",pad(E-8)) if E>=8 else (pad(E),"()")) if E%8==0 else (pad(E),"()")
            else:
                r=q%8 or 8; kv=(pad(q-r),pad(r,4))
        else: kv=c[p%len(c)]
        big="Call<BTreeMap<K, V>>" if called and mode=="C" else None
        if not called: kv=tuple(s.uq(x) if x[0]!="S" else x for x in kv)
        elif not big: s.keep+=["BTreeMap<%s, %s>"%kv,"Option<BTreeMap<%s, %s>>"%kv]
        s.keep.append("IntoIter<%s, %s>"%kv)
        if len(small)>1 and small[0][0]=="call": s.keep+=["VecDeque<(%s, %s)>"%kv,"Option<VecDeque<(%s, %s)>>"%kv]
        return ("MapC" if big else "Map")+"<%s, %s>"%kv,32
    pick=0
    def ring(s,evs,el):
        for e in evs:
            subs=[q for v,q in e[2]] if e[0]=="sw" else [e[3]] if e[0]=="opt" else []
            for q in subs:
                h=[x for x in q if x[0] in("Vec","Tree","call","opt","sw") and s.addrs([x]) and (s.addrs([x])[0]==el or (add(s.addrs([x])[0],el,-1)[0]=="k" and add(s.addrs([x])[0],el,-1)[1]<4096))]
                if h: return h
                r=s.ring(q,el)
                if r: return r
    def deque(s,t,E,dep,mode):
        el=atom(("m",add(atom(DI),("k",8)),8)); h=s.ring(fold(Fn(t).go()),el)
        if not h: raise No("deque elems %x"%t)
        if len(h)==1 and h[0][0]=="call" and h[0][2]==el:
            f=fold(Fn(h[0][1]).go())
            if len(f)==1 and f[0][0]=="sw" and f[0][1] is None: return "VecDeque<%s>"%s.struct(s.fields([x for v,q in f[0][2] for x in q if x[0]!="loop" and not(x[0]=="sw" and x[1] is None)],atom(DI),dep+1,mode),E)[0]
        return "VecDeque<%s>"%s.struct(s.fields(h,el,dep+1,mode),E)[0]
    def top(s,va,mode):
        ev=fold(Fn(va).go())
        if len(ev)==1 and ev[0][0]=="sw" and ev[0][1] is None and len([1 for v,q in ev[0][2] if q])==1:
            body=[x for v,q in ev[0][2] for x in q if x[0]!="loop" and not(x[0]=="sw" and x[1] is None)]
            f=s.fields(body,atom(DI),0,mode); m=max(a+z for a,t,z in f)
            c=sorted({i.operands[1].imm for i in Fn(va).I.values() if i.mnemonic in("add","sub") and i.operands[1].type==X86_OP_IMM and i.op_str[:3]!="rsp" and i.operands[1].imm>=m})
            if not c: raise No("stride %x"%m)
            return "[%s]"%s.named(s.struct(f,c[s.pick%len(c)])[0])
        return s.named(s.struct(s.fields(ev,atom(DI),0,mode))[0])
    def named(s,t): return t if re.fullmatch("S[0-9]+",t) else s.uq(t)
    def fields(s,evs,B,dep,mode):
        out=[]; k=0
        while k<len(evs):
            e=evs[k]; nx=evs[k+1] if k+1<len(evs) else None
            if e[0]=="Vec": out.append((rel(e[1],B),"Vec<%s>"%pad(e[2]) if e[2]>1 else "Vec<u8>",24))
            elif e[0]=="Tree":
                c=s.tree(e,dep,mode); o=rel(e[1],B)
                if c[0][0]=="free": q=c[0][1]; kv=("u64",pad(q-8)) if q%8==0 and q>8 else (pad(q),"()")
                else: kv=c[s.pick%len(c)]
                kv=tuple(s.uq(x) if x[0]!="S" else x for x in kv); s.keep.append("IntoIter<%s, %s>"%kv); out.append((o,"BTreeMap<%s, %s>"%kv,24))
            elif e[0]=="opt":
                if nx and nx[0]=="Vec" and e[1]==add(nx[1],("k",16)) and e[2]=="0":
                    el=atom(("m",add(nx[1],("k",8)),8)); body=[q for q in e[3] if q[0]!="loop" and not(q[0]=="opt" and q[1]==e[1])]
                    body=[q for q in body if q[0]!="sw" or q[1] is not None]
                    ty,z=s.struct(s.fields(body,el,dep+1,mode),nx[2]); out.append((rel(nx[1],B),"Vec<%s>"%ty,24)); k+=2; continue
                if e[2]=="M+0" and e[3] and s.addrs(e[3]):
                    o=rel(e[1],B); ty,z=s.struct(s.fields(e[3],e[1],dep,mode)); out.append((o,"Option<%s>"%ty,z)); k+=1; continue
                raise No("opt "+show(e[1])[:20]+"!="+e[2])
            elif e[0]=="call":
                if nx and nx[0]=="Vec" and nx[1]==e[2]:
                    out.append((rel(e[2],B),s.deque(e[1],nx[2],dep,mode),32)); k+=2; continue
                t,z=s.child(e[1],dep,mode); out.append((rel(e[2],B),t,z))
            elif e[0]=="sw":
                x=e[1]; sd={rng(v):q for v,q in e[2]}
                if x and x[0]=="m" and set(sd)=={"else","M+0"}:
                    v=[q for q in sd["else"] if q[0]=="Vec" and q[1]==x[1]]
                    if v: t,z=s.mapty(x[1],v[0][2],sd["else"],sd["M+0"],dep,mode); out.append((rel(x[1],B),t,z)); k+=1; continue
                raise No("switch "+",".join(sd)[:50])
            else: raise No(str(e[0]))
            k+=1
        return out
if __name__=="__main__":
    ok=0; why={}
    for l in open(os.environ["TMPDIR"]+"/fold.txt"):
        va=int(l.split()[0],16); n=int(l.split()[1]); c=int(l.split()[2][1:-1])
        try:
            g=Gen(); t=(g.top(va,"R"),); ok+=n*c; 
            if "-v" in sys.argv: print("%x %d x%d %s stubs %s"%(va,n,c,t[0] if t[0][0]!="S" or not t[0][1:].isdigit() else [d for d in g.decl if d.split("struct ")[1].startswith(t[0]+"(")][0][20:140],g.calls))
        except No as x: r=re.sub(r"[0-9a-f]{3,}","#",str(x))[:40]; why.setdefault(r,[0,[]]); why[r][0]+=n*c; why[r][1].append("%x"%va)
        except Exception as x: r=repr(x)[:60]; why.setdefault(r,[0,[]]); why[r][0]+=n*c; why[r][1].append("%x"%va)
    print("ok bytes",ok)
    for r,(b,a) in sorted(why.items(),key=lambda x:-x[1][0])[:40]: print(b,r,a[:6])
