
// Negative control: the profile is one opaque destructor, so the drop at +0x400 becomes a GOT call.
pub struct Profile(pub [u64; 0x2a8 / 8 - 1], pub bool);
impl Drop for Profile {
    #[inline(never)]
    fn drop(&mut self) {
        std::hint::black_box((|_: &mut Profile| {}) as fn(&mut Profile))(self)
    }
}
impl Profile {
    #[inline(never)]
    pub fn without_sampling(mut self) -> Self {
        self.1 = std::hint::black_box(false);
        self
    }
}
