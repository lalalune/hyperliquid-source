// The private owner releases elements and storage separately.
#[derive(De)]
#[serde(from = "Vec<agents::ExtraAgent>")]
#[repr(C)]
pub struct Extras {
    capacity: usize,
    ptr: std::ptr::NonNull<agents::ExtraAgent>,
    length: usize,
}
impl From<Vec<agents::ExtraAgent>> for Extras {
    fn from(value: Vec<agents::ExtraAgent>) -> Self {
        let (ptr, length, capacity) = value.into_raw_parts();
        Self { capacity, ptr: std::ptr::NonNull::new(ptr).unwrap(), length }
    }
}
impl Drop for Extras {
    #[inline(always)]
    fn drop(&mut self) {
        // SAFETY: From consumes a Vec and saves its exact allocation and element
        // count. No other method can access or resize that allocation. Release
        // the initialized elements once, then free the original buffer as empty.
        let p = self.ptr.as_ptr();
        unsafe {
            std::ptr::drop_in_place(std::ptr::slice_from_raw_parts_mut(p, self.length));
            drop(Vec::from_raw_parts(p, 0, self.capacity));
        }
    }
}
