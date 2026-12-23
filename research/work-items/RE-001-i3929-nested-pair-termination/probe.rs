#![allow(dead_code)]
#[repr(C, align(8))]
struct Owner([u8; 160]);
extern "C-unwind" {
    fn middle_impl(p: *mut u8);
}
#[inline(never)]
fn middle(p: *mut u8) {
    unsafe { middle_impl(p) }
}
extern "C-unwind" {
    fn last_impl(p: *mut u8);
}
#[inline(never)]
fn last(p: *mut u8) {
    unsafe { last_impl(p) }
}
extern "C-unwind" {
    fn first_impl(p: *mut u8);
}
#[inline(never)]
fn first(p: *mut u8) {
    unsafe { first_impl(p) }
}
struct Guard<const I: u8>(*mut u8);
impl<const I: u8> Drop for Guard<I> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let p = self.0;
            match I {
                0 => first(p),
                1 => last(p.add(120)),
                _ => unreachable!(),
            }
        }
    }
}
#[inline(always)]
unsafe fn pair(p: *mut u8) {
    let _last = Guard::<1>(p);
    middle(p.add(80));
}
impl Drop for Owner {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let p = self.0.as_mut_ptr();
            let _first = Guard::<0>(p);
            pair(p);
        }
    }
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Owner> as *const ());
}
