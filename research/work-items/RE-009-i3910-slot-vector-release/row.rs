#![allow(dead_code, private_interfaces)]

type SlotKey = [u64; 7];
type U256 = [u64; 4];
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
    #[cfg(not(single_buffer))]
    Owned4(Vec<u8>),
}

#[repr(C)]
pub struct Row(SlotKey, Result<U256, Error>);
// The caller supplies the only live owner of an initialized row.
pub unsafe fn release_row(r: *mut Row) {
    std::ptr::drop_in_place(r)
}
