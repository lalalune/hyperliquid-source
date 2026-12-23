#[repr(C)]
struct First([usize; 9]);
#[repr(C)]
struct Second([u8; 48], u8);
extern "C-unwind" {
    fn first(p: *mut usize);
    fn second(p: *mut u8);
}
impl Drop for First {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { first(self.0.as_mut_ptr()) }
    }
}
#[inline(never)]
unsafe fn release(s: &mut Second) {
    second(s.0.as_mut_ptr())
}
impl Drop for Second {
    #[inline(always)]
    fn drop(&mut self) {
        if self.1 <= 1 {
            unsafe { release(self) }
        }
    }
}
#[repr(C)]
struct Owner(First, Second);
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Owner> as *const ());
}
