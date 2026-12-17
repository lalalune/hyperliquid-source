extern "Rust" {
    pub fn ext_may_unwind(p: *mut u8);
}

pub struct FieldA(pub [u8; 0x28]);

impl Drop for FieldA {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { ext_may_unwind(self.0.as_mut_ptr()) }
    }
}
