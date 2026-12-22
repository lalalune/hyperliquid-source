extern "C-unwind" {
    fn finish0(p: *mut usize);
}
struct Field0([usize; 25]);
impl Drop for Field0 {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { finish0(self.0.as_mut_ptr()) }
    }
}
extern "C-unwind" {
    fn finish1(p: *mut usize);
}
struct Field1([usize; 25]);
impl Drop for Field1 {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { finish1(self.0.as_mut_ptr()) }
    }
}
extern "C-unwind" {
    fn finish2(p: *mut usize);
}
struct Field2([usize; 25]);
impl Drop for Field2 {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { finish2(self.0.as_mut_ptr()) }
    }
}
extern "C-unwind" {
    fn finish3(p: *mut usize);
}
struct Field3([usize; 25]);
impl Drop for Field3 {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { finish3(self.0.as_mut_ptr()) }
    }
}
extern "C-unwind" {
    fn finish4(p: *mut usize);
}
struct Field4([usize; 25]);
impl Drop for Field4 {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { finish4(self.0.as_mut_ptr()) }
    }
}
extern "C-unwind" {
    fn finish5(p: *mut usize);
}
struct Field5([usize; 25]);
impl Drop for Field5 {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { finish5(self.0.as_mut_ptr()) }
    }
}
extern "C-unwind" {
    fn finish6(p: *mut usize);
}
struct Field6([usize; 25]);
impl Drop for Field6 {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { finish6(self.0.as_mut_ptr()) }
    }
}
extern "C-unwind" {
    fn finish7(p: *mut usize);
}
struct Field7([usize; 25]);
impl Drop for Field7 {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { finish7(self.0.as_mut_ptr()) }
    }
}
#[repr(C)]
struct Owner(
    Field0,
    Field1,
    Field2,
    Field3,
    Field4,
    Field5,
    Field6,
    Field7,
);
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Owner> as *const ());
}
