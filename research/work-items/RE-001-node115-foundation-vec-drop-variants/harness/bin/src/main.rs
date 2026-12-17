//! Layout probes for `drop_in_place::<Vec<T>>` where `T` has out-of-line drop glue (project-authored, MIT).
//! `E<N>` is 8 + 8*N bytes, align 8; its only drop work is `D::drop`, kept out of line.
use core::hint::black_box;

pub struct D(pub u64);
impl Drop for D {
    #[inline(never)]
    fn drop(&mut self) {
        let p = black_box(self);
        if p.0 == 7 { panic!("probe"); }
    }
}

#[repr(C)]
pub struct E<const N: usize>(pub D, pub [u64; N]);

#[inline(never)]
pub fn keep<T>() {
    let f: unsafe fn(*mut T) = core::ptr::drop_in_place::<T>;
    black_box(f);
}

pub fn run() {
    keep::<Vec<E<18>>>(); // element size 0x98
    keep::<Vec<E<20>>>(); // element size 0xa8
    keep::<Vec<E<21>>>(); // element size 0xb0
    keep::<Vec<E<24>>>(); // element size 0xc8
    keep::<Vec<E<25>>>(); // element size 0xd0
    keep::<Vec<E<27>>>(); // element size 0xe0
    keep::<Vec<E<30>>>(); // element size 0xf8
    keep::<Vec<E<33>>>(); // element size 0x110
    keep::<Vec<E<36>>>(); // element size 0x128
    keep::<Vec<E<37>>>(); // element size 0x130
    keep::<Vec<E<41>>>(); // element size 0x150
    keep::<Vec<E<42>>>(); // element size 0x158
    keep::<Vec<E<46>>>(); // element size 0x178
    keep::<Vec<E<65>>>(); // element size 0x210
    keep::<Vec<E<73>>>(); // element size 0x250
    keep::<Vec<E<78>>>(); // element size 0x278
    keep::<Vec<E<80>>>(); // element size 0x288
    keep::<Vec<E<86>>>(); // element size 0x2b8
    keep::<Vec<E<88>>>(); // element size 0x2c8
    keep::<Vec<E<123>>>(); // element size 0x3e0
    keep::<Vec<E<161>>>(); // element size 0x510
}

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    run();
}
