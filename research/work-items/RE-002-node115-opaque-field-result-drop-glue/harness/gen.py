import sys,importlib.util
E="rmp_serde::decode::Error"
T=[];X=[]
def add(*t): T.extend(t)
def next_(k,v): X.append(f"<std::collections::btree_map::IntoIter<{k},{v}> as Iterator>::next as *const ()")
def drop_(t): X.append(f"core::ptr::drop_in_place::<{t}> as *const ()")
for t in ("std::io::Error",E,"String"): drop_(t)
def wraps(c,full=True):
    add(c,f"Result<{c},{E}>")
    for n in (1,2,3,4): add(f"Q<{n},{c}>",f"Result<Q<{n},{c}>,{E}>",f"Result<S<{n},{c},1>,{E}>")
    add(f"Result<S<0,{c},1>,{E}>",f"Result<S<0,{c},2>,{E}>")
exec(open(sys.argv[1]).read())
T=list(dict.fromkeys(T)); X=list(dict.fromkeys(X)); H=chr(35)
h=H+"""![allow(dead_code)]
use std::collections::{BTreeMap,VecDeque};
"""+H+"""[global_allocator] static G: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub type A20=[u8;20]; pub type H32=[u8;32];
pub struct P<const N:usize>([u64;N]);
pub struct B<const N:usize>([u8;N]);
pub enum L1<K,V>{Small(VecDeque<(K,V)>),Large(BTreeMap<K,V>)}
"""+H+"""[repr(C)] pub struct S<const A:usize,T,const B:usize>([u64;A],T,[u64;B]);
"""+H+"""[repr(C)] pub struct Q<const A:usize,T>([u64;A],T);
"""+globals().get("DEFS","")
h+=f"static TAB:[unsafe fn(*mut ());{len(T)}]=unsafe{{[\n"
h+="".join(f"std::mem::transmute(core::ptr::drop_in_place::<{t}> as unsafe fn(*mut {t})),\n" for t in T)
h+=f"]}};\nstatic EX:[fn()->*const ();{len(X)}]=["+"".join(f"||{e},\n" for e in X)+"];\nfn main(){let i=std::env::args().count();std::hint::black_box(EX[i]());unsafe{TAB[i](std::hint::black_box(core::ptr::null_mut()))}}\n"
open("src/main.rs","w").write(h); print(len(T),len(X))
