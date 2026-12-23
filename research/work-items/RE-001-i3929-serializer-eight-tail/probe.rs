extern "C-unwind" {
    fn opaque(p: *mut u8, b: usize, n: usize, c: usize) -> usize;
}
#[no_mangle]
#[inline(never)]
unsafe fn emit(p: *mut u8, b: usize, n: usize, c: usize) -> usize {
    opaque(p, b, n, c)
}
unsafe fn build(p: *mut u8, b: usize, c: usize) -> usize {
    if *p == 1 {
        unreachable!()
    }
    emit(p, b, 8, c)
}
fn main() {
    std::hint::black_box(build as *const ());
}
