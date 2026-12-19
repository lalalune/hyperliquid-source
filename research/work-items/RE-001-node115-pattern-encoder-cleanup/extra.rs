#[repr(C)]
pub struct Model(Batch, String);
#[repr(transparent)]
pub struct Batch(Vec<std::mem::ManuallyDrop<Entry>>);
impl Drop for Batch {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            items(std::ptr::slice_from_raw_parts_mut(
                self.0.as_mut_ptr().cast::<Entry>(),
                self.0.len(),
            ));
        }
    }
}
#[no_mangle]
pub static ENCODER: unsafe fn(*mut Model) = std::ptr::drop_in_place::<Model>;
