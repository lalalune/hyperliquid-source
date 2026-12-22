use std::sync::atomic::{AtomicUsize, Ordering};
extern "C-unwind" {
    fn other(p: *mut usize);
}
struct Other(usize);
impl Drop for Other {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { other(&mut self.0) }
    }
}
use std::mem::ManuallyDrop as Hold;
#[repr(C)]
struct Table([usize; 4], unsafe fn(*mut State));
#[repr(C)]
struct State(AtomicUsize, usize, *const Table);
#[repr(C)]
struct Owner(Hold<Other>, [usize; 109], *mut State, u8);
impl Drop for Owner {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            match self.3 {
                3 => {
                    let p = self.2;
                    if (*p)
                        .0
                        .compare_exchange(204, 132, Ordering::AcqRel, Ordering::Acquire)
                        .is_err()
                    {
                        ((*(*p).2).1)(p)
                    }
                }
                0 => Hold::drop(&mut self.0),
                _ => (),
            }
        }
    }
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Owner> as *const ());
}
