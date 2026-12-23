// Compile-only layout experiment. Never link or install this allocator.
extern crate alloc;
use alloc::collections::BTreeMap;
use alloc::collections::VecDeque;
#[repr(C)]
pub struct Row([u64; 4], Nested);
#[repr(C)]
pub struct Nested(Map<13, [u64; 4], [u64; 9]>, Map<12, [u32; 5], [u32; 18]>);
#[allow(dead_code)]
enum Map<const N: usize, K, V> {
    Flat(VecDeque<[u64; N]>),
    Tree(BTreeMap<K, V>),
}
#[no_mangle]
pub fn consume(rows: VecDeque<Row>) {
    drop(rows)
}
#[no_mangle]
pub fn nested(n: Nested) {
    drop(n)
}
struct SizedRelease;
extern "C" {
    fn release(ptr: *mut u8, size: usize, flags: i32);
}
// No allocations are made. The external sized release models only these 8-aligned layouts.
unsafe impl core::alloc::GlobalAlloc for SizedRelease {
    unsafe fn alloc(&self, _: core::alloc::Layout) -> *mut u8 {
        core::ptr::null_mut()
    }
    unsafe fn dealloc(&self, p: *mut u8, l: core::alloc::Layout) {
        release(p, l.size(), 0)
    }
}
#[global_allocator]
static A: SizedRelease = SizedRelease;
use alloc::collections::btree_map::IntoIter;
#[no_mangle]
pub fn next_large(i: &mut IntoIter<[u64; 4], [u64; 9]>) -> Option<([u64; 4], [u64; 9])> {
    i.next()
}
#[no_mangle]
pub fn next_small(i: &mut IntoIter<[u32; 5], [u32; 18]>) -> Option<([u32; 5], [u32; 18])> {
    i.next()
}
