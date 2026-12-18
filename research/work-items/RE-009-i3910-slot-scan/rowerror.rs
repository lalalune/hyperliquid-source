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

#[cfg(not(local_drop))]
pub unsafe fn release_error(e: *mut Error) {
    std::ptr::drop_in_place(e)
}

#[cfg(local_drop)]
#[inline(never)]
pub unsafe fn release_error<T>(e: *mut T) {
    std::ptr::drop_in_place(e)
}
