use std::{cmp::Reverse, collections::BinaryHeap, num::NonZeroI32};
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Due(pub NonZeroI32, pub u32, pub u32);
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Key(pub Due, pub User, pub u64);
type Queue = BinaryHeap<Reverse<Key>>;
pub static PUSH: fn(&mut Queue, Reverse<Key>) = Queue::push;
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Key>() == 40 && size_of::<Due>() == 12);
    assert!(offset_of!(Key, 2) == 0 && offset_of!(Key, 0) == 8 && offset_of!(Key, 1) == 20);
    assert!(offset_of!(Tracker, 1) == 24);
};
