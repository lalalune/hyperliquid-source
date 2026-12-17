use std::collections::HashMap;
#[derive(Clone)]
pub struct State(pub u64);
#[derive(Clone)]
pub struct Table(pub State, pub HashMap<[u8; 20], (), ()>);
fn main() {
    std::hint::black_box(Table::clone as fn(&Table) -> Table);
}
use std::alloc::{GlobalAlloc, Layout};
extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_free(ptr: *mut u8);
}
struct Alloc;
unsafe impl GlobalAlloc for Alloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if l.align() <= 16 && l.align() <= l.size() {
            _rjem_malloc(l.size())
        } else {
            _rjem_mallocx(l.size(), l.align().trailing_zeros() as i32)
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, _: Layout) {
        _rjem_free(p)
    }
}
#[global_allocator]
static A: Alloc = Alloc;
