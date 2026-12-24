//! Collector 0x2371da0: filter_map over 0xa0-byte pairs into 0xa0-byte rows. Names and contents are stand-ins.
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;
pub struct Zst;
pub struct Ctx(u64);
#[repr(C)]
pub struct Val { v: [u64; 19] }
#[repr(C)]
pub struct Pair { v: Val, k: u64 }
/// Six owned buffers, the last one optional (row drop 0x22fe8a0).
#[repr(C)]
pub struct Out { a: String, b: String, c: String, d: String, e: String, f: Option<String>, g: [u64; 2] }
const _: () = assert!(size_of::<Pair>() == 0xa0 && size_of::<Out>() == 0xa0);
unsafe extern "Rust" { fn ext(z: &Zst, c: &Ctx, k: &u64, v: &Val) -> Option<Out>; }
/// Yields key and value references itself: a slice iterator with a separate map adapter keeps one pointer more.
pub struct Pairs<'a>(std::slice::Iter<'a, Pair>);
impl<'a> Iterator for Pairs<'a> {
    type Item = (&'a u64, &'a Val);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> { self.0.next().map(|p| (&p.k, &p.v)) }
}
fn it<'a>(r: &'a [Pair], z: &'a Zst, c: &'a Ctx) -> impl Iterator<Item = Out> + 'a {
    Pairs(r.iter()).filter_map(move |(k, v)| unsafe {
        if v.v[3] == 7 { return None; }
        let o = ext(z, c, k, v);
        if *k == 9 { drop(o); ext(z, c, &1, v) } else { o }
    })
}
#[inline(never)] pub fn one(r: &[Pair], z: &Zst, c: &Ctx) -> Vec<Out> { it(r, z, c).collect() }
pub mod far { use super::*; #[inline(never)] pub fn f(x: &(Vec<Pair>, Zst, Ctx)) -> (Vec<Out>, u32) { (it(&x.0, &x.1, &x.2).collect(), 2) } }
fn main() {
    black_box(far::f as fn(&(Vec<Pair>, Zst, Ctx)) -> (Vec<Out>, u32));
    black_box(one as fn(&[Pair], &Zst, &Ctx) -> Vec<Out>);
}
