// SPDX-License-Identifier: MIT
use std::collections::{BTreeMap, VecDeque};
#[repr(transparent)]
pub struct Row([u64; 34]);
#[inline(never)]
fn inspect(r: &mut Row) {
    if std::hint::black_box(r).0[0] == 1 {
        panic!()
    }
}
impl Drop for Row {
    #[inline(always)]
    fn drop(&mut self) {
        inspect(self)
    }
}
#[unsafe(no_mangle)]
pub static TREE: unsafe fn(*mut BTreeMap<(), Row>) = std::ptr::drop_in_place;
#[unsafe(no_mangle)]
pub static QUEUE: unsafe fn(*mut VecDeque<Row>) = std::ptr::drop_in_place;
fn main() {
    std::hint::black_box((TREE, QUEUE));
}
