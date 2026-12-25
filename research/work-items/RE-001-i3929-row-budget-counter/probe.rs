#[repr(C)]
struct Row([u64; 2], [u64; 2], u64, f64, u16, u8);
#[repr(C)]
struct State(*mut usize, *mut Vec<Row>, *const usize, *mut usize, usize);
unsafe fn build(s: &mut &mut State, row: Row) -> bool {
    let s = &mut **s;
    let f = row.5;
    let Row(a, b, c, d, e, _) = row;
    let rem = s.0;
    *s.0 = (*s.0).wrapping_sub(1);
    let i = s.4;
    let dst = (*s.1).as_mut_ptr().add(*s.2).add(i);
    (*dst).0 = a;
    (*dst).1 = b;
    (*dst).2 = c;
    (*dst).3 = d;
    (*dst).4 = e;
    (*dst).5 = f;
    *s.3 = (*s.3).wrapping_add(1);
    s.4 = i + 1;
    *rem == 0
}
fn main() {
    std::hint::black_box(build as *const ());
}
