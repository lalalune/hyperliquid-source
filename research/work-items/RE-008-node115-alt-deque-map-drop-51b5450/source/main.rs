use std::alloc::{GlobalAlloc, Layout};
use std::hint::black_box;
struct SizedAlloc;

extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

#[inline(always)]
fn align_flags(layout: &Layout) -> i32 {
    if layout.align() <= 16 && layout.align() <= layout.size() {
        0
    } else {
        layout.align().trailing_zeros() as i32
    }
}

unsafe impl GlobalAlloc for SizedAlloc {
    #[inline(always)]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        match align_flags(&layout) {
            0 => _rjem_malloc(layout.size()),
            flags => _rjem_mallocx(layout.size(), flags),
        }
    }

    #[inline(always)]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        _rjem_sdallocx(ptr, layout.size(), align_flags(&layout))
    }
}

#[global_allocator]
static ALLOC: SizedAlloc = SizedAlloc;
use std::collections::BTreeMap;
use std::collections::VecDeque;

extern "Rust" {
    fn ext_drop(p: *mut u8);
}

// Stand-ins for the two out-of-line drop_in_place::<T> copies the #115 bodies call
// (0x51c4410 for map values, 0x57e28b0 for deque rows). The real T is not recovered.
#[inline(never)]
fn drop_51c4410(p: *mut u8) { black_box(1usize); unsafe { ext_drop(p) } }
#[inline(never)]
fn drop_57e28b0(p: *mut u8) { black_box(2usize); unsafe { ext_drop(p) } }

pub struct Item([u64; 0x260 / 8]);
impl Drop for Item {
    #[inline(always)]
    fn drop(&mut self) { drop_51c4410(self as *mut Self as *mut u8) }
}

pub struct Entry([u64; 0x260 / 8]);
impl Drop for Entry {
    #[inline(always)]
    fn drop(&mut self) { drop_57e28b0(self as *mut Self as *mut u8) }
}

// Option<Tail<K>>: VecDeque capacity at +0 carries the niche
// (0x8000000000000000 = Map, 0x8000000000000001 = None).
pub enum Tail<K> { Map(BTreeMap<K, Item>), List(VecDeque<(K, Entry)>) }

// Second 8-byte key type so the twin gets its own BTreeMap/VecDeque instances.
pub struct Key(u64);

#[inline(never)]
#[no_mangle]
pub fn drop_51b5450(p: Option<Tail<u64>>) {
    drop(p)
}

#[inline(never)]
#[no_mangle]
pub fn drop_51b5fd0(p: Option<Tail<Key>>) {
    drop(p)
}

fn main() {
    black_box((drop_51b5450 as *const (), drop_51b5fd0 as *const ()));
}
