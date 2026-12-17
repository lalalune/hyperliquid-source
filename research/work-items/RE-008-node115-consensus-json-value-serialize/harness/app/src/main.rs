use cons::*;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    black_box(k1(unsafe { &*(black_box(&[0u8; 0]).as_ptr() as *const S1) }));
    black_box(k2(unsafe { &*(black_box(&[0u8; 0]).as_ptr() as *const S2) }));
    black_box(k3(unsafe { &*(black_box(&[0u8; 0]).as_ptr() as *const S3) }));
    black_box(k4(unsafe { &*(black_box(&[0u8; 0]).as_ptr() as *const S4) }));
    black_box(k5(unsafe { &*(black_box(&[0u8; 0]).as_ptr() as *const S5) }));
    black_box(k6(unsafe { &*(black_box(&[0u8; 0]).as_ptr() as *const S6) }));
    let o2: &Outer2 = unsafe { &*(black_box(&[0u8; 0]).as_ptr() as *const Outer2) };
    black_box(j3(o2));
    let v: &[u8] = black_box(&[]);
    let m: &Outer = unsafe { &*(v.as_ptr() as *const Outer) };
    black_box(j1(m));
}
