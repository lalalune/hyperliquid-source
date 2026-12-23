#![no_std]
extern crate alloc;
use alloc::collections::BTreeMap;
use alloc::collections::VecDeque;
#[repr(C)]
pub struct Row([u64; 4], Nested);
#[repr(C)]
pub struct Nested(Map<13, [u64; 12]>, Map<12, [u32; 21]>);
#[allow(dead_code)]
enum Map<const N: usize, V> {
    Flat(VecDeque<[u64; N]>),
    Tree(BTreeMap<u64, V>),
}
#[no_mangle]
pub fn consume(rows: VecDeque<Row>) {
    drop(rows)
}
#[no_mangle]
pub fn nested(n: Nested) {
    drop(n)
}
