#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    struct SizedAlloc;
    extern "C" {
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }
    unsafe impl GlobalAlloc for SizedAlloc {
        #[inline]
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            std::hint::assert_unchecked(l.size() != 0);
            if l.align() <= 16 && l.align() <= l.size() {
                _rjem_malloc(l.size())
            } else {
                _rjem_mallocx(l.size(), l.align().trailing_zeros() as i32)
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            _rjem_sdallocx(
                p,
                l.size(),
                if l.align() <= 16 && l.align() <= l.size() {
                    0
                } else {
                    l.align().trailing_zeros() as i32
                },
            )
        }
    }
    #[global_allocator]
    static A: SizedAlloc = SizedAlloc;
}
use std::{hint::black_box, panic::Location, sync::Arc};
#[repr(C)]
pub struct Slot {
    data: [u64; 2],
    id: u64,
}
use payload::Compact;
type Capture<'a> = (&'a Slot, Arc<Compact>, &'a (&'static str, u32));
#[inline(never)]
#[track_caller]
pub fn scope(id: &u64, c: Capture, flag: bool) -> Arc<Compact> {
    black_box((id, flag, Location::caller(), c.0, c.2));
    black_box(c.1)
}
#[inline(never)]
#[track_caller]
pub fn store(slot: &Slot, value: Compact) {
    let next = Arc::new(value);
    let l = Location::caller();
    let site = (l.file(), l.line());
    let id = &slot.id;
    let old = scope(id, (slot, next, &site), false);
    drop(old);
}
fn main() {
    let x = black_box(Slot {
        data: [0, 1],
        id: 2,
    });
    store(&x, black_box(Compact(Vec::new(), 3)));
    store(&x, black_box(Compact(Vec::new(), 4)));
    black_box(scope(
        &x.id,
        (&x, Arc::new(Compact(Vec::new(), 0)), &("a", 1)),
        true,
    ));
}
