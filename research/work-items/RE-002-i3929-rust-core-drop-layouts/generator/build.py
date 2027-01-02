import sys,os,subprocess,shutil
from gen import *
T=os.environ["TMPDIR"]
PRE="""%![allow(dead_code, improper_ctypes, improper_ctypes_definitions)]
use std::alloc::{GlobalAlloc, Layout};
use std::collections::{btree_map::IntoIter, BTreeMap, VecDeque};
use std::hint::black_box;
use std::mem::ManuallyDrop;
extern "C" {
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    fn _rjem_malloc(size: usize) -> *mut u8;
}
extern "C-unwind" { fn opaque(kind: usize, ptr: *mut u8); }
struct Jemalloc;
unsafe impl GlobalAlloc for Jemalloc {
    %[inline] unsafe fn alloc(&self, l: Layout) -> *mut u8 { _rjem_malloc(l.size()) }
    %[inline] unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let flags = if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 };
        _rjem_sdallocx(p, l.size(), flags)
    }
}
%[global_allocator] static A: Jemalloc = Jemalloc;
pub enum Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub enum MapC<K, V> { Small(VecDeque<(K, V)>), Large(Call<BTreeMap<K, V>>) }
/// Keeps the drop of `T` out of line.
%[repr(transparent)] pub struct Call<T>(ManuallyDrop<T>);
impl<T> Drop for Call<T> { %[inline(never)] fn drop(&mut self) { unsafe { ManuallyDrop::drop(&mut self.0) } } }
/// A drop that is not reconstructed.
pub struct Stub<const N: usize>(u64);
impl<const N: usize> Drop for Stub<N> { %[inline(never)] fn drop(&mut self) { unsafe { opaque(N, self as *mut Self as *mut u8) } } }
%[inline(never)] pub fn keep<T: ?Sized>(f: unsafe fn(*mut T)) { black_box(f); }
"""
def emit(items,d):
    """items: (module name, Gen, root type)"""
    out=[PRE]; mains=[]
    for nm,g,t in items:
        out.append("pub mod %s {\n    use super::*;\n%s\n    pub fn run() {\n%s    }\n}"%(nm,"\n".join("    "+x for x in g.decl),"".join("        keep(std::ptr::drop_in_place::<%s>);\n"%x for x in dict.fromkeys([t]+g.keep))))
        mains.append("    %s::run();"%nm)
    import kvlib
    tr,qs=kvlib.targets(); out.append(kvlib.module({q for v in qs.values() for q in v})); mains.append("    kvlib::run();")
    out.append("fn main() {\n%s\n}\n"%"\n".join(mains))
    shutil.rmtree(d,ignore_errors=True); os.makedirs(d)
    open(d+"/drops.rs","w").write("\n".join(out).replace("%","\x23"))
def compile(d,cgu=1):
    r=subprocess.run(("rustc +1.95.0 --edition 2021 --crate-type bin --crate-name drops -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Ccodegen-units=%d -Csave-temps -Clinker=/bin/true --out-dir . drops.rs"%cgu).split(),cwd=d,capture_output=True,text=True)
    if r.returncode: print(r.stderr[:3000]); return False
    for f in sorted(os.listdir(d)):
        if not(f.startswith("drops.drops.") and f.endswith(".rcgu.o")) and f!="drops.rs": (shutil.rmtree if os.path.isdir(d+"/"+f) else os.unlink)(d+"/"+f)
    return True
if __name__=="__main__":
    items=[]; seen=set()
    for l in open(T+"/fold.txt"):
        va=int(l.split()[0],16)
        for mode in "RC":
            for p in range(8):
                g=Gen(); g.pick=p
                try: t=g.top(va,mode)
                except Exception as x: continue
                k=(va,t,tuple(g.decl))
                if k in seen: continue
                seen.add(k); items.append(("t%x_%s%d"%(va,mode,p),g,t))
    print(len(items),"variants",len({i[0].split("_")[0] for i in items}),"shapes")
    for c in map(int,sys.argv[1].split(",")):
        emit(items,T+"/dr%d"%c); print(c,compile(T+"/dr%d"%c,c))
