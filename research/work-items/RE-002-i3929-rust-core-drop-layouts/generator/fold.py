from summ import *
def leafsz(d):
    """leaf and internal node sizes freed by a dying_next"""
    if d not in _l:
        r=[i.operands[1].imm for i in md.disasm(N.at(d,N.fde[d]-d),d) if i.mnemonic=="mov" and i.op_str.startswith("esi, ") and i.operands[1].type==X86_OP_IMM]
        c=[i.operands[1].imm for i in md.disasm(N.at(d,N.fde[d]-d),d) if i.mnemonic in("mov","cmov") and i.operands and i.operands[-1].type==X86_OP_IMM and i.operands[-1].imm>60]
        _l[d]=sorted(set(r or c))
    return _l[d]
_l={}
def big(v): return v is not None and len(v)>6
def mem(e):
    if e[0]=="l" and e[1]==0 and len(e[2])==1 and e[2][0][0][0]=="m": return e[2][0][0][1],e[2][0][1]
    return None,None
def fold(evs):
    out=[]
    k=0
    while k<len(evs):
        e=evs[k]
        if e[0]=="sw":
            sides=[(v,fold(o)) for v,o in e[2]]
            live=[(v,o) for v,o in sides if o]
            x=e[1]
            nx=evs[k+1] if k+1<len(evs) else None
            if not live:
                if nx and nx[0]=="tree": k+=1; continue
                k+=1; continue
            if x and x[0]=="m" and len(live)==1 and len(live[0][1])==1:
                f=live[0][1][0]
                if f[0]=="free":
                    a,c=mem(f[2])
                    if a==x[1] and f[1]==atom(("m",add(a,("k",8)),8)): out.append(("Vec",a,c)+(() if f[3]==("k",0) else (f[3],))); k+=1; continue
            if x and x[0]=="m" and len(live)==1 and live[0][0] and big(live[0][0]) and len(sides)==2:
                o=[v for v,q in sides if not q][0]
                if o and len(o)<=6: out.append(("opt",x[1],rng(o),live[0][1])); k+=1; continue
            out.append(("sw",x,[(v,o) for v,o in sides])); k+=1; continue
        if e[0]=="tree":
            r,c=mem(e[1]); nx=evs[k+1] if k+1<len(evs) else None; body=None
            if nx and nx[0]=="sw" and nx[1] and nx[1][0]=="N":
                b=[o for v,o in nx[2] if o]
                if len(b)==1:
                    q=fold(b[0])
                    while q and (q[-1][0] in("loop","Tree") or (q[-1][0]=="sw" and q[-1][1] and q[-1][1][0]=="N")): q=q[:-1]
                    body=[z for z in q if z[0]!="loop"]; k+=1
            out.append(("Tree",r if r else e[1],e[2],body)); k+=1; continue
        out.append(e); k+=1
    return out
def sh(evs):
    o=[]
    for e in evs:
        if e[0]=="Vec": o.append("Vec(%s)*%x"%(show(e[1]),e[2])+("" if len(e)<4 else " fl"+show(e[3])))
        elif e[0]=="Tree": o.append("Tree(%s)<%s>"%(show(e[1]),",".join("%x"%x for x in leafsz(e[2])))+("" if e[3]==[] else "{?}" if e[3] is None else "{"+sh(e[3])+"}"))
        elif e[0]=="opt": o.append("if(%s!=%s){%s}"%(show(e[1]),e[2],sh(e[3])))
        elif e[0]=="sw": o.append("switch(%s){%s}"%(show(atom(e[1])) if e[1] else "?"," | ".join(rng(v)+": "+sh(q) for v,q in e[2])))
        elif e[0]=="free": o.append("free(%s,%s%s)"%(show(e[1]),show(e[2]),"" if e[3]==("k",0) else ",fl "+show(e[3])))
        elif e[0]=="call": o.append("call %x[%d](%s)"%(e[1],N.fde.get(e[1],e[1])-e[1],show(e[2])))
        elif e[0]=="loop": o.append("loop")
        else: o.append("<"+" ".join(show(x) if isinstance(x,tuple) else str(x) for x in e)+">")
    return "; ".join(o)
if __name__=="__main__":
    import sys
    A=[int(x,16) for x in sys.argv[1:] if x[:2]=="0x"]; cnt={}
    if sys.argv[1]=="--cls":
        for l in open(sys.argv[2]).read().splitlines()[1:]:
            f=l.split("\t"); cnt.setdefault(f[3],[]).append((int(f[0],16),int(f[2])))
        A=[v[0][0] for v in sorted(cnt.values(),key=lambda v:-len(v)*v[0][1])]
        cnt={v[0][0]:len(v) for v in cnt.values()}
    for va in A:
        try: t=sh(fold(Fn(va).go()))
        except Exception as ex: t="ERR "+repr(ex)[:80]
        print("%x %d x%d: %s"%(va,N.fde[va]-va,cnt.get(va,1),t))
