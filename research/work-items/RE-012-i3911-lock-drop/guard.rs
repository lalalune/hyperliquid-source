// The intervening 40-byte field has a distinct out-of-crate release call.
pub struct Guard(pub [u64; 4], pub bool);
impl Drop for Guard {
    #[inline(never)]
    fn drop(&mut self) {
        std::hint::black_box((|_: &mut Guard| {}) as fn(&mut Guard))(self)
    }
}
