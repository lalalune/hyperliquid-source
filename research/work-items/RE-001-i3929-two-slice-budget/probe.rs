#[repr(C)]
struct Row([u64; 4], u64, f64, u16, u8);
#[repr(C)]
struct State(*mut usize, *mut Vec<Row>, *const usize, *mut usize, usize);
type It<'a> = std::slice::Iter<'a, Row>;
unsafe fn build(it: &mut (It, It), s: State) -> bool {
    let State(rem, v, base, count, mut index) = s;
    let mut put = |row: &Row| {
        let f = row.4;
        let Row(_, c, d, e, _) = *row;
        *rem = (*rem).wrapping_sub(1);
        let dst = (*v).as_mut_ptr().add(*base).add(index);
        let a = &row.0;
        let lo = std::arch::x86_64::_mm_loadu_si128(a.as_ptr().cast());
        let hi = std::arch::x86_64::_mm_loadu_si128(a.as_ptr().add(2).cast());
        std::arch::x86_64::_mm_storeu_si128(dst.cast(), lo);
        std::arch::x86_64::_mm_storeu_si128(dst.cast::<u8>().add(16).cast(), hi);
        (*dst).1 = c;
        (*dst).2 = d;
        (*dst).3 = e;
        (*dst).4 = f;
        *count = (*count).wrapping_add(1);
        index += 1;
        *rem == 0
    };
    it.0.any(&mut put) || it.1.any(put)
}
fn main() {
    std::hint::black_box(build as *const ());
}
