extern "C-unwind" {
    fn finish_first(p: *mut u8);
    fn finish_second(p: *mut u8);
    fn finish_pending(p: *mut u8);
}
#[repr(C)]
struct First([u8; 152]);
#[repr(C)]
struct Second([u8; 328]);
#[repr(C)]
struct Pending([u8; 1787]);
macro_rules! release {
    ($t:ty,$f:ident) => {
        impl Drop for $t {
            #[inline(never)]
            fn drop(&mut self) {
                unsafe { $f(self.0.as_mut_ptr()) }
            }
        }
    };
}
release!(First, finish_first);
release!(Second, finish_second);
release!(Pending, finish_pending);
struct Clear<'a>(&'a mut u8);
impl Drop for Clear<'_> {
    fn drop(&mut self) {
        *self.0 = 0;
    }
}
use std::mem::ManuallyDrop as Hold;
struct Guard<'a>(&'a mut Hold<First>);
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        unsafe { Hold::drop(self.0) }
    }
}
#[repr(C)]
struct Owner(Hold<First>, Hold<Second>, Hold<Pending>, u8, u8);
impl Drop for Owner {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            match self.3 {
                3 => {
                    let _g = Clear(&mut self.4);
                    Hold::drop(&mut self.2)
                }
                0 => {
                    let g = Guard(&mut self.0);
                    Hold::drop(&mut self.1);
                    drop(g)
                }
                _ => (),
            }
        }
    }
}
#[repr(C)]
struct OtherOwner([u8; 48], Hold<First>, [u8; 1248], Hold<Small>, u8, u8);
#[repr(C)]
struct Small([u8; 1497]);
extern "C-unwind" {
    fn finish_small(p: *mut u8);
}
release!(Small, finish_small);
impl Drop for OtherOwner {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            match self.5 {
                3 => {
                    let _g = Clear(&mut self.4);
                    Hold::drop(&mut self.3)
                }
                0 => Hold::drop(&mut self.1),
                _ => (),
            }
        }
    }
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Owner> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<OtherOwner> as *const ());
}
