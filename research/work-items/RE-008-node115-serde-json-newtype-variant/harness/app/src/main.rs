use cons::*;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let v: &[u8] = black_box(&[]);
    let m: &Outer = unsafe { &*(v.as_ptr() as *const Outer) };
    black_box(j1(m));
    black_box(j3(unsafe { &*(v.as_ptr() as *const States) }));
    black_box(j2(unsafe { &*(v.as_ptr() as *const SnapshotArgs) }, unsafe { &*(v.as_ptr() as *const SnapshotOptions) }));
    cons::pad::all(black_box(v.as_ptr() as *mut ()));
    cons::pad::objects(black_box(v.as_ptr() as *mut _));
}
