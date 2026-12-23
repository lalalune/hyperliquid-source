#![allow(dead_code)]
extern "C-unwind" {
    fn one(p: *mut u8);
    fn two(p: *mut u8);
}
#[repr(C)]
struct First([usize; 3]);
impl Drop for First {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { one(self.0.as_mut_ptr().cast()) }
    }
}
struct Next(std::mem::ManuallyDrop<Vec<u8>>, [usize; 48]);
impl Drop for Next {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { two(self as *mut _ as *mut u8) }
    }
}
#[repr(C)]
struct Row(First, std::mem::ManuallyDrop<Option<Next>>);
impl Drop for Row {
    fn drop(&mut self) {
        unsafe { std::mem::ManuallyDrop::drop(&mut self.1) }
    }
}
#[repr(transparent)]
struct Owner(std::mem::ManuallyDrop<Vec<Row>>);
impl Drop for Owner {
    fn drop(&mut self) {
        unsafe { std::ptr::drop_in_place(self.0.as_mut_slice()) }
    }
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Owner> as *const ());
}
