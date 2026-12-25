//! Collector of 16-byte items over a flat map of 0x510-byte records, with the units of the node (see README).
//! Record stride, field offset, capture and item layout are those of the node; names and contents are stand-ins.
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
macro_rules! weigh {
    ($x:ident: $($n:literal)*) => { $( $x = black_box($x.wrapping_mul($n)); )* };
}
macro_rules! filler {
    ($x:ident) => {
        weigh!($x: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40);
        weigh!($x: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40);
        weigh!($x: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40);
        weigh!($x: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40);
    };
}
pub struct Mark;
/// A method belongs to the unit of its self type's module.
pub trait Weight { fn weigh(x: u64) -> u64; }
impl Weight for std::vec::IntoIter<Mark> { #[inline(never)] fn weigh(mut x: u64) -> u64 { filler!(x); filler!(x); filler!(x); filler!(x); x } }
/// Uses the same inline library items as the raw vector's module, which rustc therefore merges into this unit.
pub trait Glue { fn glue(x: u64) -> u64; }
impl Glue for Vec<Mark> { #[inline(never)] fn glue(x: u64) -> u64 {
    let b = black_box(Box::new(x));
    let m = black_box(Ord::max as fn(usize, usize) -> usize)(x as usize, 3);
    let l = black_box(PartialOrd::lt as fn(&usize, &usize) -> bool)(&m, &7);
    *b + l as u64
} }
/// Collectors of other row layouts keep size and alignment as arguments of `RawVecInner::with_capacity_in`;
/// `Vec::with_capacity` would not do: rustc inlines that function there and calls `try_allocate_in` directly.
#[inline(never)]
pub fn others(n: u64) {
    black_box(black_box(0..n).collect::<Vec<u64>>());
    black_box(black_box(Some([n as u32; 3])).into_iter().collect::<Vec<[u32; 3]>>());
    black_box(black_box(Some(n as u8)).into_iter().collect::<Vec<u8>>());
}
/// Growth with two other layouts keeps size and alignment as arguments of `do_reserve_and_handle`.
#[inline(never)]
pub fn grow(bytes: &mut Vec<u8>, triples: &mut Vec<[u32; 3]>, n: usize) { bytes.reserve(n); triples.reserve(n); black_box((bytes, triples)); }
mod wide;
mod far;
fn main() {
    let n = black_box(1u64);
    black_box(wide::produce as fn(&[wide::Record], &wide::Mode) -> Vec<wide::Item>); black_box(wide::Mode::E); black_box(wide::Item::Other(3));
    black_box(wide::weight(n));
    black_box(<Vec<Mark> as Glue>::glue(n));
    others(n);
    grow(&mut black_box(Vec::new()), &mut black_box(Vec::new()), n as usize);
    black_box(<std::vec::IntoIter<Mark> as Weight>::weigh(n));
}
