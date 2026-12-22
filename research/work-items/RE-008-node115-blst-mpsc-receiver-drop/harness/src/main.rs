#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use blst::*;
fn main() {
    let n = std::env::args().count();
    let p1 = vec![blst_p1_affine::default(); n];
    let p2 = vec![blst_p2_affine::default(); n];
    let s = vec![0u8; 32 * n];
    let r1 = p1.as_slice().mult(&s, 255);
    let r2 = p2.as_slice().mult(&s, 255);
    println!("{:?} {:?}", r1.x.l[0], r2.x.fp[0].l[0]);
}
