#[repr(C)]
struct Owner(usize, usize, usize, usize, usize);
extern "C" {
    fn sdallocx(p: *mut u8, n: usize, f: i32);
}
impl Drop for Owner {
    fn drop(&mut self) {
        unsafe {
            let t = self.0;
            if t == 3 {
                if self.1 != 0 {
                    let v = self.1 as *const unsafe fn(*mut usize, usize, usize);
                    (*v.add(4))(&mut self.4, self.2, self.3)
                }
            } else {
                if self.3 as isize > 0 {
                    sdallocx(self.4 as *mut u8, self.3, 0)
                }
                if t as u32 != 2 && t != 0 && self.2 != 0 {
                    sdallocx(self.1 as *mut u8, self.2, 0)
                }
            }
        }
    }
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Owner> as *const ());
}
