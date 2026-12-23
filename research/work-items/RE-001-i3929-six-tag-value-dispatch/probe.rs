extern "C-unwind" {
    fn finish(p: *mut usize);
}
#[inline(never)]
unsafe fn child(p: *mut usize) {
    finish(p)
}
unsafe fn build(p: *mut usize) {
    let q = p.add(1);
    if *p.cast::<u8>() == 6 {
        child(*q as *mut usize)
    }
}
fn main() {
    std::hint::black_box(build as *const ());
}
