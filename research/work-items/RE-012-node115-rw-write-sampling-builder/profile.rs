
// Stand-in for the observer profile of net_utils (0x2a8 bytes) and its out-of-crate conversion
// (0x4784750, reached through a GOT slot). Its own drop glue is local, as 0x5620af0 is in the node.
pub struct Part(pub [u64; 82]);
impl Drop for Part {
    #[inline(never)]
    fn drop(&mut self) {
        std::hint::black_box((|_: &mut Part| {}) as fn(&mut Part))(self)
    }
}
pub struct Profile {
    pub part: Part,
    pub compute: Box<dyn Fn() + Send + Sync>,
    pub sample: bool,
}
impl Profile {
    #[inline(never)]
    pub fn without_sampling(mut self) -> Self {
        self.sample = false;
        self
    }
}
