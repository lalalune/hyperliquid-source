//! RE-002 node #115 Vec layout comparison. Adapted from the project's
//! RE-001-node115-foundation-vec-drop-variants harness (MIT).
use core::hint::black_box;

#[repr(transparent)]
struct Member(u64);

impl Drop for Member {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(self).0 == 7 {
            panic!("probe");
        }
    }
}

#[repr(C)]
struct Entry<const PREFIX: usize, const SUFFIX: usize>([u64; PREFIX], Member, [u64; SUFFIX]);

#[inline(never)]
fn keep<T>() {
    let destroy: unsafe fn(*mut T) = core::ptr::drop_in_place::<T>;
    black_box(destroy);
}

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    // Each group includes a displaced member and a different stride.
    keep::<Vec<Entry<11, 60>>>();
    keep::<Vec<Entry<10, 61>>>();
    keep::<Vec<Entry<11, 59>>>();

    keep::<Vec<Entry<3, 14>>>();
    keep::<Vec<Entry<2, 15>>>();
    keep::<Vec<Entry<3, 15>>>();

    // Reproduce the former candidate's layout, retaining it as a negative.
    keep::<Vec<Entry<1, 22>>>();
}
