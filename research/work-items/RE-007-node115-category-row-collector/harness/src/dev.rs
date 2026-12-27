//! Build devices, no claim about the node: they keep size and alignment as arguments of the raw vector's helpers and
//! make rustc merge the raw vector's module into the codegen unit of the vector's module.
use std::hint::black_box;
pub struct Mark;
/// Uses the same inline library items as the raw vector's module, which rustc therefore merges into this unit.
pub trait Glue { fn glue(x: u64) -> u64; }
impl Glue for Vec<Mark> { #[inline(never)] fn glue(x: u64) -> u64 {
    let b = black_box(Box::new(x));
    let m = black_box(Ord::max as fn(usize, usize) -> usize)(x as usize, 3);
    let l = black_box(PartialOrd::lt as fn(&usize, &usize) -> bool)(&m, &7);
    *b + l as u64
} }
#[inline(never)]
pub fn others(n: u64) {
    black_box(black_box(0..n).collect::<Vec<u64>>());
    black_box(black_box(Some([n as u32; 3])).into_iter().collect::<Vec<[u32; 3]>>());
    black_box(black_box(Some(n as u8)).into_iter().collect::<Vec<u8>>());
}
/// Growth with two other layouts keeps size and alignment as arguments of `do_reserve_and_handle`.
#[inline(never)]
pub fn grow(bytes: &mut Vec<u8>, triples: &mut Vec<[u32; 3]>, n: usize) { bytes.reserve(n); triples.reserve(n); black_box((bytes, triples)); }
pub fn all(n: u64) {
    black_box(<Vec<Mark> as Glue>::glue(n));
    others(n);
    grow(&mut black_box(Vec::new()), &mut black_box(Vec::new()), n as usize);
}
