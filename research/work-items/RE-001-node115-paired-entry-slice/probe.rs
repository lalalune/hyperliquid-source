// MIT. Layout adapted from RE-001-i3906-iterator-tag-loops/probe.rs.
use std::{mem::ManuallyDrop, ptr::drop_in_place};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[cfg(cow)]
type V = std::borrow::Cow<'static, [[usize; 4]]>;
#[cfg(not(any(wide, cow)))]
type V = Option<Vec<[usize; 4]>>;
#[cfg(wide)]
type V = Option<Vec<[usize; 8]>>;
#[repr(C)]
pub struct Pair(
    u32,
    [u32; 9],
    ManuallyDrop<V>,
    [usize; 9],
    ManuallyDrop<V>,
    [usize; 16],
);
impl Drop for Pair {
    fn drop(&mut self) {
        // The later buffer is always initialized. Tag 2 omits the earlier
        // buffer. Neither field is dropped automatically.
        unsafe {
            ManuallyDrop::drop(&mut self.4);
            if self.0 != 2 {
                ManuallyDrop::drop(&mut self.2);
            }
        }
    }
}
#[repr(C)]
pub struct Item([usize; PREFIX], Pair, usize, Pair, usize);
#[no_mangle]
pub fn glue() -> unsafe fn(*mut [Item]) {
    drop_in_place::<[Item]>
}
const _: () = assert!(size_of::<Item>() == 592 + 8 * PREFIX);

#[cfg(not(long))]
const PREFIX: usize = 7;
#[cfg(long)]
const PREFIX: usize = 8;

#[cfg(iterators)]
type Iter = std::vec::IntoIter<Item>;
#[cfg(iterators)]
type Both = (Option<Iter>, Option<Iter>);

#[cfg(iterators)]
#[no_mangle]
pub fn two() -> unsafe fn(*mut Both) {
    drop_in_place::<Both>
}

#[cfg(iterators)]
#[no_mangle]
pub fn one() -> unsafe fn(*mut Iter) {
    drop_in_place::<Iter>
}
