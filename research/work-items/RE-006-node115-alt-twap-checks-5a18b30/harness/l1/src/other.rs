//! Other users of the map helpers. They only decide how rustc groups generic code into units. MIT.
use crate::l1_map::{entry::Entry, iter::Iter};
use crate::total::total;
macro_rules! sums { ($($n:literal)*) => { 0usize $(^ {
    #[inline(never)]
    fn sum(rows: Iter<'_, u32, [u64; $n]>) -> usize { total(rows.map(|(k, v)| *k as usize ^ v[$n - 1] as usize), 0) }
    #[inline(never)]
    fn first(rows: &mut Iter<'_, u32, [u64; $n]>) -> Option<u64> { let a = rows.next()?.1[0]; Some(a ^ rows.next()?.1[1]) }
    sum as usize ^ first as usize
})* } }
macro_rules! entries { ($($n:literal)*) => { 0usize $(^ Entry::<u32, [u16; $n]>::or_default as usize ^ Entry::<u32, [u16; $n]>::or_insert as usize)* } }
#[inline(never)]
pub fn keep() -> usize { sums!(2 3 4 5) ^ entries!() }
