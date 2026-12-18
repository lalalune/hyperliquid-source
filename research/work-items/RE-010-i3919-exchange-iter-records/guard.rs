// MIT. Keep the element drop visible at the two Vec::IntoIter call sites.
#[repr(transparent)]
pub struct Guard(ManuallyDrop<Record>);

impl Drop for Guard {
    #[inline(never)]
    fn drop(&mut self) {
        // SAFETY: This is the only drop of the initialized record.
        unsafe { ManuallyDrop::drop(&mut self.0) }
    }
}

#[unsafe(no_mangle)]
pub fn cleanup() -> unsafe fn(*mut std::vec::IntoIter<Guard>) {
    std::ptr::drop_in_place
}
