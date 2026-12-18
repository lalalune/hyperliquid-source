// Separate destructor following the slot-release probe. The outer
// wrapper transfers its only owned error to release_error on drop.
mod rowerror {
    use super::Report;
    #[repr(u64)]
    pub enum RowError {
        Plain0,
        Plain1,
        Dynamic(Report),
        Owned3(String),
        Owned4(Vec<u8>),
    }
    pub unsafe fn release_error(error: *mut RowError) {
        std::ptr::drop_in_place(error)
    }
}
struct OwnedError(std::mem::ManuallyDrop<rowerror::RowError>);
impl Drop for OwnedError {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { rowerror::release_error(&mut *self.0) }
    }
}
type Row = (Key, Result<Slot, OwnedError>);
