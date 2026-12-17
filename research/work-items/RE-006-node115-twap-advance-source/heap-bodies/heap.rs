use std::{cmp::Reverse, collections::BinaryHeap, num::NonZeroI32};
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub struct Time(u32, u32);
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub struct Stamp(NonZeroI32, Time);
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub struct Entry(Stamp, [u8; 20], u64);
type Heap = BinaryHeap<Reverse<Entry>>;
pub static POP: fn(&mut Heap) -> Option<Reverse<Entry>> = Heap::pop;
pub static PUSH: fn(&mut Heap, Reverse<Entry>) = Heap::push;
