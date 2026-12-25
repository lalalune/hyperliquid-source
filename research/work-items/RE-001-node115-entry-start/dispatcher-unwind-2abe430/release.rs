#![no_std]
unsafe extern "C-unwind" {
    fn first(p: *mut u8);
    fn finish(p: *mut u8);
}
struct Guard(*mut u8);
impl Drop for Guard {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { cleanup(self.0) }
    }
}
#[inline(never)]
unsafe fn cleanup(p: *mut u8) {
    unsafe { finish(p) }
}
#[unsafe(no_mangle)]
pub unsafe extern "C-unwind" fn release(p: *mut u8) {
    let _guard = Guard(p);
    unsafe { first(p) }
}
