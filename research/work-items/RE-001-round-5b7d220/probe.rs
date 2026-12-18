#![allow(dead_code)]
mod l1_map;
use l1_map::L1Map;

#[derive(Clone,Copy,PartialEq,Eq,PartialOrd,Ord)]
pub struct Digest(pub [u8;32]);

#[inline(never)]
fn project(v:&L1Map<Digest,()>)->Vec<Digest>{
    v.iter().map(|(a,_)|a).cloned().collect()
}
fn main(){std::hint::black_box(project as *const ());}
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
