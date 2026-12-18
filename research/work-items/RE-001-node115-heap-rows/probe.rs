use grow::Large;
use std::{cmp::Reverse, collections::BinaryHeap, num::NonZeroI32};
#[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
pub struct Row((NonZeroI32, u32, u32), [u8; 20], u64);
type Small = Reverse<Row>;
#[no_mangle]
pub fn pop(a: &mut BinaryHeap<Large>) -> Option<Large> {
    a.pop()
}
#[no_mangle]
pub fn push(a: &mut BinaryHeap<Large>, v: Large) {
    a.push(v)
}
#[no_mangle]
pub fn remove(a: &mut BinaryHeap<Small>) -> Option<Small> {
    a.pop()
}
fn main() {
    std::hint::black_box((pop as fn(_) -> _, push as fn(_, _), remove as fn(_) -> _));
}
