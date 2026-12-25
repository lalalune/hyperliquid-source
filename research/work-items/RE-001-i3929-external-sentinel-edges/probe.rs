extern "C-unwind" {
    fn finish(p: *mut usize);
}
#[inline(never)]
unsafe fn child(p: *mut usize) {
    finish(p)
}
unsafe fn build<const N: u8>(p: *mut usize) {
    if match N {
        1 => *p.cast::<u8>().add(104) != 2,
        _ => *p != 1 << 63,
    } {
        child(p)
    }
}
fn main() {
    std::hint::black_box((build::<1> as *const (), build::<2> as *const ()));
}
