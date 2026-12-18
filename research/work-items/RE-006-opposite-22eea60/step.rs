use core::num::NonZeroI64;
use std::collections::btree_map;

#[repr(C)]
pub struct Level {
    pub head: Option<usize>,
    payload: [u64; 14],
}

const _: [(); 128] = [(); std::mem::size_of::<Level>()];

#[inline(never)]
pub fn walk<'a>(tree: &mut btree_map::Iter<'a, NonZeroI64, Level>) -> Option<(&'a NonZeroI64, &'a Level)> {
    tree.next()
}
