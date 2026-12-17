#![allow(dead_code)]
use std::collections::BTreeMap;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Validator([u8; 32]);
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Address([u8; 20]);
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct CValidator([u8; 20]);
pub struct Signature([u64; 8], u8);
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
#[repr(C)]
pub struct ValueState<A, B> {
    first: L1Map<A, Signature>,
    second: L1Map<B, Signature>,
}
#[repr(C)]
pub struct Record<A, B> {
    height: u64,
    first: L1Map<A, Signature>,
    second: L1Map<B, Signature>,
    digest: [u8; 32],
}
pub type Votes = Record<Validator, CValidator>;
pub type Quorum = Record<Address, CValidator>;
#[unsafe(no_mangle)]
pub fn votes() -> unsafe fn(*mut Votes) {
    core::ptr::drop_in_place::<Votes>
}
#[unsafe(no_mangle)]
pub fn quorum() -> unsafe fn(*mut Quorum) {
    core::ptr::drop_in_place::<Quorum>
}
#[inline(never)]
fn walk<K>(m: BTreeMap<K, Signature>) {
    for row in m {
        std::hint::black_box(row);
    }
}
#[unsafe(no_mangle)]
pub fn drive() {
    std::hint::black_box((votes(), quorum()));
    std::hint::black_box(
        core::ptr::drop_in_place::<BTreeMap<Address, Signature>> as unsafe fn(*mut _),
    );
    walk::<CValidator>(std::hint::black_box(Default::default()));
    walk::<Validator>(std::hint::black_box(Default::default()));
}
#[cfg(not(trees))]
#[unsafe(no_mangle)]
pub fn state() -> unsafe fn(*mut ValueState<Validator, CValidator>) {
    core::ptr::drop_in_place::<ValueState<Validator, CValidator>>
}

#[repr(C)]
pub struct Entry([u8; 32], ValueState<Validator, CValidator>);

#[cfg(not(trees))]
#[unsafe(no_mangle)]
pub fn vectors() {
    std::hint::black_box(core::ptr::drop_in_place::<Vec<Entry>> as unsafe fn(*mut _));
    std::hint::black_box(core::ptr::drop_in_place::<Vec<Votes>> as unsafe fn(*mut _));
}

#[cfg(trees)]
fn main() {
    drive();
}
