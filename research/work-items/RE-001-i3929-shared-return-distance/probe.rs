#![allow(dead_code)]
#[repr(C, align(8))]
struct Owner([u8; 7299]);
extern "C-unwind" {
    fn parent_impl(p: *mut u8);
}
#[inline(never)]
fn parent(p: *mut u8) {
    unsafe { parent_impl(p) }
}
extern "C-unwind" {
    fn shared_impl(p: *mut u8);
}
#[inline(never)]
fn shared(p: *mut u8) {
    unsafe { shared_impl(p) }
}
extern "C-unwind" {
    fn leaf_impl(p: *mut u8);
}
#[inline(never)]
fn leaf(p: *mut u8) {
    unsafe { leaf_impl(p) }
}
struct Guard<const I: u8>(*mut u8);
impl<const I: u8> Drop for Guard<I> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let p = self.0;
            match I {
                0 => *p.add(3561) = 0,
                1 => *p.add(7297) = 0,
                _ => unreachable!(),
            }
        }
    }
}
impl Drop for Owner {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let p = self.0.as_mut_ptr();

            match *p.add(7298) {
                3 => {
                    let _end = Guard::<1>(p);
                    parent(p.add(3624))
                }
                0 => {
                    if *p.add(3600) == 3 && *p.add(3584) == 3 && *p.add(3576) == 3 {
                        match *p.add(3568) {
                            0 => shared(p.add(184)),
                            3 => match *p.add(3562) {
                                0 => shared(p.add(1304)),
                                3 => {
                                    let _flag = Guard::<0>(p);
                                    leaf(p.add(2384))
                                }
                                _ => (),
                            },
                            _ => (),
                        }
                    }
                }
                _ => (),
            }
        }
    }
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Owner> as *const ());
}
