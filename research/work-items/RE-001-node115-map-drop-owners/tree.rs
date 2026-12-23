#![allow(dead_code)]
use std::collections::BTreeMap;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
pub struct Payload([u64; 39]);
impl Drop for Payload {
    #[inline(never)]
    fn drop(&mut self) {
        std::hint::black_box(self);
    }
}
#[repr(C)]
pub struct Entry([u64; 2], Payload);
type Tree = BTreeMap<[u32; 3], Vec<Entry>>;
const _: () = assert!(std::mem::size_of::<Entry>() == 328);
#[unsafe(no_mangle)]
pub fn tree() -> unsafe fn(*mut Tree) {
    std::ptr::drop_in_place::<Tree>
}
