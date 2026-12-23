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
    let q = p.add(2);
    if (p.cast::<u128>().read_unaligned()) == 0 && *q.cast::<u16>() == 418 {
        special(p.add(3))
    } else {
        rest(q)
    }
}
unsafe fn plain(p: *mut usize) {
    let tag = *p.cast::<u16>();
    if tag == 418 {
        special(p.add(1))
    } else if tag == 419 {
        return;
    } else {
        rest(p)
    }
}
fn main() {
    std::hint::black_box(plain as *const ());
    std::hint::black_box(build as *const ());
}
