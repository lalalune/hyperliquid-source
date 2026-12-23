// MIT. Model the tag-5 vector's count-controlled release of 648-byte pairs.
#[repr(transparent)]
struct Many(Vec<std::mem::ManuallyDrop<Pair>>);

impl Drop for Many {
    #[inline(always)]
    fn drop(&mut self) {
        for i in 0..self.0.len() {
            // SAFETY: Each element starts initialized. This private owner
            // visits every index once. Vec only frees the storage afterward.
            unsafe { std::mem::ManuallyDrop::drop(&mut self.0[i]) }
        }
    }
}
