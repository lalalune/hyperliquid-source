#![allow(dead_code)]
#[repr(C, align(8))]
struct Owner([u8; 4592]);
extern "C-unwind" {
    fn before_impl(p: *mut u8);
}
#[inline(never)]
fn before(p: *mut u8) {
    unsafe { before_impl(p) }
}
extern "C-unwind" {
    fn base_impl(p: *mut u8);
}
#[inline(never)]
fn base(p: *mut u8) {
    unsafe { base_impl(p) }
}
extern "C-unwind" {
    fn tail_impl(p: *mut u8);
}
#[inline(never)]
fn tail(p: *mut u8) {
    unsafe { tail_impl(p) }
}
extern "C-unwind" {
    fn shared_impl(p: *mut u8);
}
#[inline(never)]
fn shared(p: *mut u8) {
    unsafe { shared_impl(p) }
}
extern "C-unwind" {
    fn nested_impl(p: *mut u8);
}
#[inline(never)]
fn nested(p: *mut u8) {
    unsafe { nested_impl(p) }
}
struct Guard<const I: u8>(*mut u8);
impl<const I: u8> Drop for Guard<I> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let p = self.0;
            match I {
                0 => tail(p.add(0xb8)),
                1 => base(p),
                2 => *p.add(0x11d9) = 0,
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

            match *p.add(0x11ec) {
                3 => {
                    let _tail = Guard::<0>(p);
                    match *p.add(0x11e0) {
                        3 => match *p.add(0x11da) {
                            0 => shared(p.add(0x688)),
                            3 => {
                                let _flag = Guard::<2>(p);
                                nested(p.add(0xc00))
                            }
                            _ => (),
                        },
                        0 => shared(p.add(0xe8)),
                        _ => (),
                    }
                }
                0 => {
                    let _tail = Guard::<0>(p);
                    let _base = Guard::<1>(p);
                    before(p.add(0x98))
                }
                _ => (),
            }
        }
    }
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Owner> as *const ());
}
