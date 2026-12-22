extern "C-unwind" {
    fn run_a(p: *mut usize);
    fn run_b(p: *mut usize);
}
#[repr(C)]
struct Block<const N: usize>([usize; N]);
impl<const N: usize> Drop for Block<N> {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { run_b(self.0.as_mut_ptr()) }
    }
}
#[inline(never)]
unsafe fn drop_a(p: *mut usize) {
    run_a(p)
}
use std::mem::ManuallyDrop as Hold;
#[repr(C)]
struct One(Block<3>, [usize; 32]);
impl Drop for One {
    #[inline(always)]
    fn drop(&mut self) {
        if self.1[0] != 1 << 63 {
            unsafe { drop_a(self.1.as_mut_ptr()) }
        }
    }
}
#[repr(C)]
struct Pair(Lead, Block<3>);
#[repr(C)]
struct Lead([usize; 28]);
impl Drop for Lead {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { run_a(self.0.as_mut_ptr()) }
    }
}
#[repr(C)]
struct Two(Hold<Pair>);
impl Drop for Two {
    #[inline(always)]
    fn drop(&mut self) {
        if self.0 .0 .0[0] != 1 << 63 {
            unsafe { Hold::drop(&mut self.0) }
        }
    }
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<One> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<Two> as *const ());
}
