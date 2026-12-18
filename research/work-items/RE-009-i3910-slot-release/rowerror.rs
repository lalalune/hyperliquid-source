// Five cleanup paths modeled after RE-009-i3923-abci-lthash-erase.
#![allow(dead_code)]
pub struct Report(std::ptr::NonNull<Header>);
struct Header(&'static unsafe fn(*mut Header));

impl Drop for Report {
    fn drop(&mut self) {
        // A live report must provide a valid destructor in its first table slot.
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

pub unsafe fn release_error(error: *mut Error) {
    unsafe { std::ptr::drop_in_place(error) }
}
