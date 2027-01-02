import sys,os,re,sqlite3,json,glob,struct
sys.path.insert(0,os.environ.get("RUST_CORE_TOOLS","tools")); sys.path.insert(0,"tools")
from relnode import Node
import capstone
from capstone.x86 import *
import sym
N=Node(); sym.TAB[0]=N.at; md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); md.detail=True
NORET=(0x63f0a50,0x1680cab)
class Cfg:
    def __init__(s,va):
        s.va=va; s.end=N.fde[va]; s.I={i.address:i for i in md.disasm(N.at(va,s.end-va),va)}
        L=sorted(s.I); s.nx=dict(zip(L,L[1:]+[s.end])); s.n=0; s.succ={}; s.tabs={}; s.cfg(); s.ipd(); s.loops()
    def jt(s,a):
        for x in reversed(sorted(x for x in s.I if x<a)[-8:]):
            i=s.I[x]
            if i.mnemonic=="lea" and i.operands[1].mem.base==X86_REG_RIP:
                t=s.nx[x]+i.operands[1].mem.disp; out=[]
                for k in range(256):
                    d=t+struct.unpack("<i",N.at(t+4*k,4))[0]
                    if d not in s.I: break
                    out.append(d)
                return t,out
        return None,[]
    def cfg(s):
        todo=[s.va]
        while todo:
            a=todo.pop()
            if a in s.succ or a not in s.I: continue
            i=s.I[a]; m=i.mnemonic; n=s.nx[a]
            if m=="jmp":
                o=i.operands[0]; r=[]
                if o.type==X86_OP_IMM: r=[o.imm] if o.imm in s.I else []
                elif o.type==X86_OP_REG: t,r=s.jt(a); s.tabs[a]=t
                r=list(dict.fromkeys(r))
            elif m in("ret","ud2"): r=[]
            elif m[0]=="j": r=[i.operands[0].imm,n]
            elif m=="call" and i.operands[0].type==X86_OP_IMM and i.operands[0].imm in NORET: r=[]
            else: r=[n]
            s.succ[a]=r; todo+=r
    def ipd(s):
        E="E"; succ={a:(s.succ[a] or [E]) for a in s.succ}; pred={}
        for a in succ:
            for b in succ[a]: pred.setdefault(b,[]).append(a)
        order=[]; seen={E}; st=[(E,iter(pred.get(E,[])))]
        while st:
            x,it=st[-1]
            for y in it:
                if y not in seen: seen.add(y); st.append((y,iter(pred.get(y,[])))); break
            else: order.append(x); st.pop()
        num={x:k for k,x in enumerate(order)}; d={E:E}; ch=True
        while ch:
            ch=False
            for x in reversed(order):
                if x==E: continue
                n=None
                for y in succ[x]:
                    if y not in d: continue
                    if n is None: n=y; continue
                    p,q=n,y
                    while p!=q:
                        while num[p]<num[q]: p=d[p]
                        while num[q]<num[p]: q=d[q]
                    n=p
                if n is not None and d.get(x)!=n: d[x]=n; ch=True
        s.pd=d
    def loops(s):
        s.heads=set(); col={s.va:1}; stk=[(s.va,iter(s.succ[s.va]))]
        while stk:
            x,it=stk[-1]
            for y in it:
                if col.get(y)==1: s.heads.add(y)
                elif y in s.succ and y not in col: col[y]=1; stk.append((y,iter(s.succ[y]))); break
            else: col[x]=2; stk.pop()
def reg(r):
    n=md.reg_name(r); m=re.fullmatch(r"r(\d+)([dwb]?)",n)
    if m: return m.group(1),{"":64,"d":32,"w":16,"b":8}[m.group(2)],0
    if n[0]=="r": return n[1:],64,0
    if n[0]=="e": return n[1:],32,0
    if n in("al","bl","cl","dl"): return n[0]+"x",8,0
    if n in("ah","bh","ch","dh"): return n[0]+"x",8,8
    if n in("sil","dil","bpl","spl"): return n[:2],8,0
    if n in("ax","bx","cx","dx","si","di","bp","sp"): return n,16,0
    return n,128,0
db=sqlite3.connect("file:"+os.environ.get("RUST_CORE_TOOLS","tools")+"/node115.sqlite?mode=ro",uri=True)
LAB={}
for p in sorted(glob.glob("research/byte-windows/*.json")):
    for w in json.load(open(p))["windows"]:
        if w["target"]=="node115": LAB[w["start"]]=w["label"]
DYT={a for a,l in LAB.items() if "dying_next" in l}
for sh in {r[0] for t in DYT for r in db.execute("select shape from fn where start=?",(t,))}: DYT.update(r[0] for r in db.execute("select start from fn where shape=?",(sh,)))
