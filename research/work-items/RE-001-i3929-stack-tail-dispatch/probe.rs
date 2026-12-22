extern "C-unwind" {
    fn middle(p: *mut usize);
    fn finish(p: *mut usize);
}
#[repr(C)]
struct Middle([usize; 5]);
impl Drop for Middle {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { middle(self.0.as_mut_ptr()) }
    }
}
#[repr(C)]
struct Last([usize; 1]);
impl Drop for Last {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { finish(self.0.as_mut_ptr()) }
    }
}
#[repr(C)]
struct Owner([usize; 2], Middle, Last);
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Owner> as *const ());
}
