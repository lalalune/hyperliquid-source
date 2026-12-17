// ABI witness only. A potentially unwinding destructor models the nested drop edge.
// The sentinel and item fields are synthetic and outside the compared wrapper.
pub struct Item(pub [u64; 14]);
impl Drop for Item {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(black_box(self.0[0]) != u64::MAX);
    }
}
pub struct Payload(pub Vec<Vec<Item>>, pub [u64; 8]);

#[inline(never)]
pub fn owned(lock: &PadLock, payload: Payload, loc: &[u64; 2], mode: u32) -> [u64; 7] {
    maybe_block_in_place(
        move || {
            let inner = &lock.inner;
            let payload = payload;
            let site = Site::Caller(*loc);
            let site_ref = &site;
            worker_scope_sret(
                inner,
                move || {
                    black_box((lock, payload, site_ref));
                    [0u64; 7]
                },
                false,
            )
        },
        mode,
    )
}
