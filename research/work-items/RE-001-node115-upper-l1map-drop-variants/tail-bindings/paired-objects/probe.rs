use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::ptr::drop_in_place;
struct SizedAlloc;
extern "C" {
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
unsafe impl GlobalAlloc for SizedAlloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        _rjem_mallocx(
            l.size(),
            if l.align() <= 16 && l.size() >= l.align() {
                0
            } else {
                l.align().trailing_zeros() as i32
            },
        )
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        _rjem_sdallocx(
            p,
            l.size(),
            if l.align() <= 16 && l.size() >= l.align() {
                0
            } else {
                l.align().trailing_zeros() as i32
            },
        )
    }
}
#[global_allocator]
static A: SizedAlloc = SizedAlloc;
pub enum Rows<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
fn pair<K, V>() {
    black_box(drop_in_place::<Rows<K, V>> as unsafe fn(*mut _));
    black_box(drop_in_place::<BTreeMap<K, V>> as unsafe fn(*mut _));
}
#[no_mangle]
pub fn probes() {
    pair::<u64, u64>();
    pair::<u32, [u32; 2]>();
    pair::<[u32; 2], [u32; 3]>();
    pair::<u64, [u64; 6]>();
    pair::<u32, [u64; 2]>();
    pair::<[u32; 0], [u64; 9]>();
    pair::<[u64; 2], [u32; 5]>();
    pair::<[u32; 2], [u8; 21]>();
    pair::<u64, [u64; 3]>();
    pair::<[u8; 20], u64>();
    pair::<[u64; 2], [u64; 4]>();
}
