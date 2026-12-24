//! Collector 0x234e4a0: 0x40-byte rows into 0x158-byte rows, two captures. Names and row contents are stand-ins.
use std::collections::BTreeMap;
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;
pub struct S(u64);
pub struct T(u64);
#[derive(Clone, Copy)]
pub struct User([u8; 20]);
#[repr(C)]
pub struct Row { name: String, user: User, master: User }
#[repr(C)]
pub struct Out { k: String, r: BTreeMap<u64, String>, v: [u64; 37] }
const _: () = assert!(size_of::<Row>() == 0x40 && size_of::<Out>() == 0x158);
unsafe extern "Rust" { fn ext(i: &Row, t: &T, s: &S) -> Out; }
#[inline(never)]
fn build(i: &Row, t: &T, s: &S) -> Out { unsafe { let mut o = ext(i, t, s); if o.v[0] == 9 { o = ext(i, t, s); } o } }
fn it<'a>(rows: &'a [Row], t: &'a T, s: &'a S) -> impl Iterator<Item = Out> + 'a {
    rows.iter().map(move |i| build(i, t, s))
}
/// Two callers in different codegen units keep the collector out of line and visible outside its unit.
#[inline(never)] pub fn one(rows: &[Row], t: &T, s: &S) -> Vec<Out> { it(rows, t, s).collect() }
pub mod far { use super::*; #[inline(never)] pub fn f(x: &(Vec<Row>, T, S)) -> (Vec<Out>, u32) { (it(&x.0, &x.1, &x.2).collect(), 2) } }
/// Vectors of other alignments in the collector's codegen unit: with them the element alignment of
/// RawVecInner::with_capacity_in stays a variable, and LLVM joins malloc's result and the dangling pointer as pointers.
pub mod mixed {
    #[inline(never)]
    pub fn f(n: &[u32]) -> (Vec<u16>, Vec<String>, Vec<[u8; 20]>) {
        (n.iter().map(|x| *x as u16).collect(),
         n.iter().map(|x| { let mut s = String::with_capacity(4); s.push(*x as u8 as char); s }).collect(),
         n.iter().map(|x| [*x as u8; 20]).collect())
    }
}
fn main() {
    black_box(mixed::f(black_box(&[3, 4])));
    black_box(far::f as fn(&(Vec<Row>, T, S)) -> (Vec<Out>, u32));
    black_box(one as fn(&[Row], &T, &S) -> Vec<Out>);
}
