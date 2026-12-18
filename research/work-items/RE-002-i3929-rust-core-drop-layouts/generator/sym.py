import re,struct
M64=(1<<64)-1; MIN=1<<63
TAB=[None]
def lin(c,ts):
    ts=tuple(sorted(((a,k&M64) for a,k in ts.items() if k&M64),key=repr)); return ("k",c&M64) if not ts else ("l",c&M64,ts)
def parts(e):
    if e[0]=="k": return e[1],{}
    if e[0]=="l": return e[1],dict(e[2])
    return 0,{e:1}
def add(a,b,s=1):
    c,t=parts(a); d,u=parts(b); t=dict(t)
    for x,k in u.items(): t[x]=t.get(x,0)+s*k
    return lin(c+s*d,t)
def mul(a,k):
    c,t=parts(a); return lin(c*k,{x:v*k for x,v in t.items()})
def atom(a): return lin(0,{a:1})
def atoms(e):
    if e[0]=="k": return set()
    r=set()
    for a in ([a for a,_ in e[2]] if e[0]=="l" else e[2]): r=r.union(atoms(a) if a[0] in("op","k","l") else {a})
    return r
def sx(x,b=64): return x-(1<<b) if x>>(b-1)&1 else x
def ev(e,env):
    if e[0]=="k": return e[1]
    if e[0]=="l": return (e[1]+sum((ev(a,env) if a[0]=="op" else env[a])*k for a,k in e[2]))&M64
    n=e[1]; v=[ev(x,env) for x in e[2]]
    if n=="and": return v[0]&v[1]
    if n=="or": return v[0]|v[1]
    if n=="xor": return v[0]^v[1]
    if n=="shr": return v[0]>>(v[1]&63)
    if n=="sar": return (sx(v[0])>>(v[1]&63))&M64
    if n=="shl": return (v[0]<<(v[1]&63))&M64
    if n=="trunc": return v[0]&((1<<v[1])-1)
    if n=="sext": return sx(v[0]&((1<<v[1])-1),v[1])&M64
    if n=="if": return v[1] if v[0] else v[2]
    if n=="not": return ~v[0]&M64
    if n=="cc": return int(cc(*v))
    b=TAB[0](v[0],4); return struct.unpack("<i",b)[0]&M64 if b else 0
def cc(c,op,a,b,w):
    m=(1<<w)-1; a=a&m; b=b&m; cf=of=False
    if op==0: r=(a-b)&m; cf=a<b; of=sx(a,w)-sx(b,w)!=sx(r,w)
    elif op==1: r=a&b
    else: r=(a+b)&m; cf=a+b>m; of=sx(a,w)+sx(b,w)!=sx(r,w)
    zf=r==0; sf=bool(r>>(w-1)&1)
    return {"e":zf,"ne":not zf,"b":cf,"ae":not cf,"be":cf or zf,"a":not(cf or zf),"s":sf,"ns":not sf,"o":of,"no":not of,"l":sf!=of,"ge":sf==of,"le":zf or sf!=of,"g":not zf and sf==of}[c]
SM=list(range(0,48))
def dom(a):
    if a[0]=="m" and a[2]==1: return list(range(256))
    if a[0]=="m" and a[2]==4: return SM+[0x7fffffff,0x80000000,0xffffffff,0x3b9aca00,0x3b9aca01]
    if a[0]=="m" and a[2]==2: return SM+[65535]
    if a[0] in("m","N"): return SM+[4096,MIN-1]+[MIN+i for i in range(48)]+[M64]
def op(n,*a):
    if all(x[0]=="k" for x in a): return ("k",ev(("op",n,a),{})&M64)
    return ("op",n,a)
def width(v):
    if v[0]=="k": return v[1].bit_length() if isinstance(v[1],int) else 64
    if v[0]=="op":
        if v[1]=="trunc": return v[2][1][1]
        if v[1]=="cc": return 1
        if v[1]=="and": return min(width(x) for x in v[2])
        if v[1] in("xor","or"): return max(width(x) for x in v[2])
        return 64
    if v[1]==0 and len(v[2])==1 and v[2][0][1]==1 and v[2][0][0][0]=="m": return 8*v[2][0][0][2]
    return 64
def show(e):
    if e[0]=="k":
        if not isinstance(e[1],int): return str(e[1])
        return "%x"%e[1] if e[1]<MIN else "MIN+%d"%(e[1]-MIN) if e[1]<MIN+4096 else "-%x"%((1<<64)-e[1])
    if e[0]=="op": return e[1]+"("+",".join(map(show,e[2]))+")"
    o=[]
    for a,k in e[2]:
        if a==("r0","di"): t="@"
        elif a[0]=="m": t="["+show(a[1])+"]"+({1:"b",4:"d",2:"w"}.get(a[2],""))
        elif a[0]=="op": t=show(a)
        elif a[0] in("N","I","H"): t=a[0]+str(a[1])
        else: t="?"+str(a[0])
        o.append(t+("*%x"%k if k!=1 else ""))
    return "+".join(o+([("%x"%e[1]) if e[1]<MIN else "-%x"%((1<<64)-e[1])] if e[1] else []))
