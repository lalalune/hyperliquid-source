//! Collector 0x2380f50: 0x510-byte rows into 0x38-byte values, three captures. Names and row contents are stand-ins.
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
pub struct Row { a: [u64; 10], id: u64, b: [u64; 151] }
#[repr(C)]
pub struct Out { k: String, r: BTreeMap<u64, String>, v: u64 }
const _: () = assert!(size_of::<Row>() == 0x510 && size_of::<Out>() == 0x38);
unsafe extern "Rust" { fn ext(s: &S, u: &User, id: u64, t: &T) -> Out; }
#[inline(never)]
fn build(s: &S, u: &User, id: u64, t: &T) -> Out { unsafe { let mut o = ext(s, u, id, t); if o.v == 9 { o = ext(s, u, id ^ 1, t); } o } }
fn it<'a>(rows: &'a [Row], s: &'a S, u: &'a User, t: &'a T) -> impl Iterator<Item = Out> + 'a {
    rows.iter().map(move |r| build(s, &{ *u }, r.id, t))
}
/// Two callers in different codegen units keep the collector out of line and visible outside its unit.
#[inline(never)] pub fn one(rows: &[Row], s: &S, u: &User, t: &T) -> Vec<Out> { it(rows, s, u, t).collect() }
pub mod far { use super::*; #[inline(never)] pub fn f(x: &(Vec<Row>, S, User, T)) -> (Vec<Out>, u32) { (it(&x.0, &x.1, &x.2, &x.3).collect(), 2) } }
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
    black_box(far::f as fn(&(Vec<Row>, S, User, T)) -> (Vec<Out>, u32));
    black_box(one as fn(&[Row], &S, &User, &T) -> Vec<Out>);
}
