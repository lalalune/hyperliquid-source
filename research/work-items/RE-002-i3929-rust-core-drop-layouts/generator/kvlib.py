"""Which (K, V) layout gives each target dying_next: compile candidates, compare bodies."""
import os,sys,json,subprocess,shutil,re
from fold import *
from relobj import members,demangle
from relnode import Linker
T=os.environ["TMPDIR"]; D=T+"/kvlib"
def ty(a,n): return "()" if n==0 else {1:"[u8; %d]",2:"[u16; %d]",4:"[u32; %d]",8:"[u64; %d]",16:"[u128; %d]"}[a]%(n//a)
def combos(q):
    out=[]
    for a in (1,2,4,8,16):
        for b in (1,2,4,8,16):
            for k in (a,a*2,q-q%b if q%b==0 else None):
                if k is None or k>q: continue
                v=q-k
                if v%b or (v==0 and b>1): continue
                out.append((ty(a,k),ty(b,v)))
    return list(dict.fromkeys(out))
def module(qs):
    o=["pub mod kvlib {","    use super::*;","    pub fn run() {"]
    for q in sorted(qs):
        for k,v in combos(q): o.append("        keep(std::ptr::drop_in_place::<IntoIter<%s, %s>>); keep(std::ptr::drop_in_place::<BTreeMap<%s, %s>>);"%(k,v,k,v))
    return "\n".join(o+["    }","}"])
def targets():
    trees={}; todo=[int(l.split()[0],16) for l in open(T+"/fold.txt")]; seen=set()
    for d in range(4):
        nxt=[]
        for f in todo:
            for (t,) in db.execute("select distinct dst from ref where src=? and kind in (?,?)",(f,"call","jmp")):
                if t in DYT: trees[t]=leafsz(t)
                elif t in N.fde and t not in seen: seen.add(t); nxt.append(t)
        todo=nxt
    qs={}
    for t,L in trees.items():
        if len(L)==1:
            for q in range(1,(L[0]-108)//11+2):
                if (8+11*q+4+7)//8*8==L[0]-96 or (8+11*q+4+15)//16*16==L[0]-96 or (11*q+12+15)//16*16+16==L[0]-96: qs.setdefault(t,[]).append(q)
    return trees,qs
def build(qs):
    os.makedirs(D,exist_ok=True); src=["use std::collections::btree_map::IntoIter;","use std::hint::black_box;","\x23[inline(never)] pub fn keep<T>(f: unsafe fn(*mut T)) { black_box(f); }","fn main() {"]
    for q in sorted(qs):
        for k,v in combos(q): src.append("    keep(std::ptr::drop_in_place::<IntoIter<%s, %s>>); keep(std::ptr::drop_in_place::<std::collections::BTreeMap<%s, %s>>);"%(k,v,k,v))
    src.append("}")
    open(D+"/kv.rs","w").write("\n".join(src)+"\n")
    subprocess.run("rustc +1.95.0 --edition 2021 --crate-type bin -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Ccodegen-units=16 -Csave-temps -Clinker=/bin/true --out-dir . kv.rs".split(),cwd=D,check=True,capture_output=True)
def table(targets):
    import glob
    objs=[o for f in sorted(glob.glob(str(D)+"/*.o")) for o in members(f)]
    lk=Linker(N,objs); res={}
    fs=[(demangle(n),b,r) for o in objs for k,n,b,r in o.funcs() if "dying_next" in n]
    for t in targets:
        n=N.fde[t]-t
        for nm,b,r in fs:
            if len(b)==n and lk.fields(b,r,t)[0] is not None:
                m=re.search(r"IntoIter<(.*),alloc::alloc::Global>",nm); res.setdefault(t,[]).append(m.group(1) if m else nm)
    return res,fs
if __name__=="__main__":
    trees={}; todo=[int(l.split()[0],16) for l in open(T+"/fold.txt")]; seen=set()
    for d in range(4):
        nxt=[]
        for f in todo:
            for (t,) in db.execute("select distinct dst from ref where src=? and kind in (?,?)",(f,"call","jmp")):
                if t in DYT: trees[t]=leafsz(t)
                elif t in N.fde and t not in seen: seen.add(t); nxt.append(t)
        todo=nxt
    qs={}
    for t,L in trees.items():
        if len(L)==1:
            for q in range(1,(L[0]-108)//11+2):
                if (8+11*q+4+7)//8*8==L[0]-96 or (8+11*q+4+15)//16*16==L[0]-96 or (11*q+12+15)//16*16+16==L[0]-96: qs.setdefault(t,[]).append(q)
    print(len(trees),"dying_next targets",len(qs),"sized")
    build({q for v in qs.values() for q in v})
    res,fs=table(list(trees)); print(len(fs),"compiled;",len(res),"targets matched")
    json.dump({hex(k):v for k,v in res.items()},open(T+"/kv.json","w"),indent=0)
    for t in trees:
        if t not in res: print("no match %x"%t,trees[t],qs.get(t))
def scan(d):
    global D
    D=d; tr,qs=targets(); res,fs=table(list(tr)); json.dump({hex(k):v for k,v in res.items()},open(T+"/kv.json","w"),indent=0)
    return tr,res
