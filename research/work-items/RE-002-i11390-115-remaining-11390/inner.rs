#[repr(C)]
pub struct In<const Q: usize>(T2, [u64; 4], isize, *mut u8, usize, [u64; Q]);
unsafe extern "C" {
    fn sdallocx(p: *mut u8, n: usize, flags: i32);
}
impl<const Q: usize> Drop for In<Q> {
    fn drop(&mut self) {
        if self.2 > 0 {
            unsafe {
                sdallocx(self.3, (self.2 as usize).wrapping_mul(32), 0);
            }
        }
    }
}
