#[repr(C)]
struct Row(
    [u64; 2],
    u64,
    f64,
    u64,
    u16,
    u8,
    [u64; 2],
    [u64; 2],
    [u8; 12],
    [u8; 20],
);
#[repr(C)]
struct State(*mut Vec<Row>, *const usize, *mut usize, usize);
unsafe fn build(s: &mut &mut State, row: Row) {
    let s = &mut **s;
    let e = row.4;
    let f = row.5;
    let Row(a, b, c, d, _, _, g, h, i, k) = row;
    let index = s.3;
    let base = *s.1;
    let dst = (*s.0).as_mut_ptr().add(base).add(index);
    (*dst).0 = a;
    (*dst).1 = b;
    (*dst).2 = c;
    (*dst).3 = d;
    (*dst).4 = e;
    (*dst).5 = f;
    (*dst).6 = g;
    (*dst).7 = h;
    (*dst).8 = i;
    (*dst).9 = k;
    *s.2 = (*s.2).wrapping_add(1);
    s.3 = index + 1;
}
fn main() {
    std::hint::black_box(build as *const ());
}
