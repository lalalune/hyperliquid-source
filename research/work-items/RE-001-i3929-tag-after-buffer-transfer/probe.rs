#![allow(dead_code)]
#[repr(C)]
struct Body(usize, *mut u8, usize, usize);
extern "C" {
    fn sdallocx(p: *mut u8, n: usize, f: i32);
}
extern "C-unwind" {
    fn parse_impl(a: u32, x: usize, y: usize) -> u32;
}
#[inline(never)]
unsafe fn parse(a: u32, x: usize, y: usize) -> u32 {
    parse_impl(a, x, y)
}
struct Guard(usize, *mut u8);
impl Drop for Guard {
    fn drop(&mut self) {
        if self.0 as isize > 0 {
            unsafe { sdallocx(self.1, self.0, 0) }
        }
    }
}
#[inline(never)]
unsafe fn build(out: *mut u8, body: Body, x: usize, y: usize) -> *mut u8 {
    let guard = Guard(body.0, body.1);
    let a = parse(1, x, y);
    std::mem::forget(guard);
    std::ptr::copy_nonoverlapping(&body, out.add(8).cast(), 1);
    out.add(4).cast::<u32>().write(a);
    out.cast::<u16>().write(200);
    out
}
fn main() {
    std::hint::black_box(build as *const ());
    std::hint::black_box(parse as *const ());
}
