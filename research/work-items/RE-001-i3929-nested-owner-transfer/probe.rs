#![allow(dead_code)]
#[repr(C, align(8))]
struct Owner([u8; 10889]);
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
                0 => *p.add(3529) = 0,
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

            match *p.add(10888) {
                3 => parent(p.add(3584)),
                0 => {
                    if *p.add(3568) == 3 && *p.add(3552) == 3 && *p.add(3544) == 3 {
                        match *p.add(3536) {
                            0 => shared(p.add(152)),
                            3 => match *p.add(3530) {
                                0 => shared(p.add(1272)),
                                3 => {
                                    let _flag = Guard::<0>(p);
                                    leaf(p.add(2352))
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
