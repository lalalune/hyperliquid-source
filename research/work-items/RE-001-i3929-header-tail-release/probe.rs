#[repr(C)]
struct Table([usize; 4], fn(&mut [u64; 85], usize, usize));
#[repr(C)]
struct Header([u64; 8], &'static Table, usize, usize, [u64; 85]);
impl Drop for Header {
    fn drop(&mut self) {
        (self.1 .1)(&mut self.4, self.2, self.3)
    }
}
extern "C-unwind" {
    fn release_tail(p: *mut u64);
}
#[repr(C)]
struct Tail(u64);
impl Drop for Tail {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { release_tail(&mut self.0) }
    }
}
#[repr(C)]
struct Pair(Header, Tail);
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Pair> as *const ());
}
