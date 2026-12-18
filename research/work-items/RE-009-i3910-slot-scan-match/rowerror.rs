#![allow(dead_code, private_interfaces)]

pub struct Report(std::ptr::NonNull<Header>);
struct Header(&'static unsafe fn(*mut Header));
impl Drop for Report {
    fn drop(&mut self) {
        unsafe { (*self.0.as_ref().0)(self.0.as_ptr()) }
    }
}
#[repr(u64)]
pub enum Error {
    Plain0,
    Plain1,
    Dynamic(Report),
    Owned3(String),
    Owned4(Vec<u8>),
}

#[inline(never)]
pub(super) unsafe fn release_error(e: *mut Error) {
    std::ptr::drop_in_place(e)
}
