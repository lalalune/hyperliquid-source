extern "C" {
    fn one(p: *mut usize);
    fn two(p: *mut usize);
}
#[inline(never)]
unsafe fn special(p: *mut usize) {
    one(p)
}
#[inline(never)]
unsafe fn rest(p: *mut usize) {
    two(p)
}
unsafe fn build(p: *mut usize) {
    if *p.add(1).cast::<u32>() == 4 {
        special(p.add(2))
    } else {
        rest(p)
    }
}
fn main() {
    std::hint::black_box(build as *const ());
}
