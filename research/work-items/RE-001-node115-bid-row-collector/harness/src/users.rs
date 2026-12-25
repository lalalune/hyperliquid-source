//! Other users of the helpers.
use crate::{map::Address, refs::Book};
#[inline(never)]
pub fn keys(m: &Book) -> Vec<&Address> { m.keys().collect() }
/// Weight on the unit of `alloc::raw_vec`: one `grow_one` per element size.
macro_rules! grow_sizes { ($x:ident: $($n:literal)*) => { $( { let mut v: Vec<[u16; $n]> = Vec::new(); v.push([$x as u16; $n]); std::hint::black_box(&mut v); } )* }; }
#[inline(never)]
pub fn grow_many(x: u64) { grow_sizes!(x: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80); }
/// Growth with another size and another alignment, so that both stay arguments of the shared helper.
#[inline(never)]
pub fn push_bytes(v: &mut Vec<u8>, w: &mut Vec<[u32; 3]>, n: usize) { v.reserve(n); w.reserve(n) }
/// Allocation of a zero-sized box in the unit of the named self type.
pub trait Empty { fn empty(); }
impl Empty for std::vec::IntoIter<crate::Mark> { #[inline(never)] fn empty() { std::hint::black_box(Box::new(())); } }
/// Another user of the drop glue of the 648-byte rows.
#[inline(never)]
pub fn push_both(v: &mut Vec<crate::bids::Both>, mut w: Vec<crate::bids::Both>) { v.push(w.swap_remove(0)); drop(w) }
