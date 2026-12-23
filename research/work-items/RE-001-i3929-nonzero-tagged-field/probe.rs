extern "C-unwind" {
    fn finish(p: *mut usize);
}
#[inline(never)]
unsafe fn child(p: *mut usize) {
    finish(p)
}
unsafe fn build(p: *mut usize) {
    let q = p.add(2);
    if *q != 0 {
        child(q)
    }
}
fn main() {
    std::hint::black_box(build as *const ());
}
