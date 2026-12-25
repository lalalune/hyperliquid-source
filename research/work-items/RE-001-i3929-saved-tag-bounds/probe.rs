use std::hint::black_box;
use std::mem::ManuallyDrop;
#[repr(C)]
struct Cursor([usize; 4]);
#[repr(C)]
struct Saved<const P: usize, const N: usize, const LAST: u32> {
    prefix: [u64; P],
    tag: u32,
    payload: [u32; N],
}
extern "C-unwind" {
    fn release_cursor(ptr: *mut usize);
    fn release_item(ptr: *mut u32);
}
impl Drop for Cursor {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { release_cursor(self.0.as_mut_ptr()) }
    }
}
impl<const P: usize, const N: usize, const LAST: u32> Drop for Saved<P, N, LAST> {
    #[inline(always)]
    fn drop(&mut self) {
        if self.tag <= LAST {
            unsafe { item(&mut self.tag) }
        }
    }
}
#[inline(never)]
unsafe fn item(tag: &mut u32) {
    release_item(tag)
}
#[repr(C)]
struct Owner<const P: usize, const N: usize, const LAST: u32>(
    ManuallyDrop<Saved<P, N, LAST>>,
    ManuallyDrop<Cursor>,
);
impl<const P: usize, const N: usize, const LAST: u32> Drop for Owner<P, N, LAST> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let g = Guard(&mut self.0);
            ManuallyDrop::drop(&mut self.1);
            std::mem::forget(g);
            if self.0.tag <= LAST {
                std::hint::cold_path();
                item(&mut self.0.tag)
            }
        }
    }
}
fn main() {
    black_box(std::ptr::drop_in_place::<Owner<0, 67, 134>> as *const ());
    black_box(std::ptr::drop_in_place::<Owner<3, 45, 2>> as *const ());
}
struct Guard<'a, T>(&'a mut ManuallyDrop<T>);
impl<T> Drop for Guard<'_, T> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { ManuallyDrop::drop(self.0) }
    }
}
