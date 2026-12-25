use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeMap, VecDeque};
struct Sized;
extern "C" {
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
}
fn flags(l: Layout) -> i32 {
    if l.align() <= 16 && l.size() >= l.align() {
        0
    } else {
        l.align().trailing_zeros() as i32
    }
}
unsafe impl GlobalAlloc for Sized {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        _rjem_mallocx(l.size(), flags(l))
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        _rjem_sdallocx(p, l.size(), flags(l))
    }
}
#[global_allocator]
static A: Sized = Sized;
type Row = (
    Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>,
    [u64; 7],
);
type Prefix = std::iter::Take<std::vec::IntoIter<Row>>;
#[no_mangle]
pub fn collect_prefix(prefix: Prefix) -> Vec<Row> { prefix.collect() }
#[no_mangle]
pub fn drop_prefix() -> unsafe fn(*mut Prefix) { std::ptr::drop_in_place }
