//! RE-002, node #115. Vec field layout probes, adapted from the MIT-licensed
//! RE-002-node115-signal-vec-layout-probes harness. No owner type is inferred.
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

#[repr(C)]
struct Container<const HEAD: usize, const PREFIX: usize, const SUFFIX: usize>(
    [u64; HEAD],
    Vec<Entry<PREFIX, SUFFIX>>,
);

#[inline(never)]
fn keep<T>() {
    let destroy: unsafe fn(*mut T) = core::ptr::drop_in_place::<T>;
    black_box(destroy);
}

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    // Vec byte offset, member byte offset, byte stride.
    keep::<Container<2, 2, 38>>(); // 16, 16, 328
    keep::<Container<3, 2, 41>>(); // 24, 16, 352
    keep::<Container<2, 0, 18>>(); // 16, 0, 152
    keep::<Container<2, 0, 33>>(); // 16, 0, 272
    keep::<Container<7, 0, 26>>(); // 56, 0, 216
    keep::<Container<2, 0, 80>>(); // 16, 0, 648
    keep::<Container<1, 0, 78>>(); // 8, 0, 632

    // The earlier same-extent candidate and independent perturbations.
    keep::<Container<3, 0, 38>>(); // 24, 0, 312
    keep::<Container<3, 2, 40>>(); // 24, 16, 344
    keep::<Container<2, 1, 39>>(); // 16, 8, 328
    keep::<Container<2, 2, 39>>(); // 16, 16, 336
}
