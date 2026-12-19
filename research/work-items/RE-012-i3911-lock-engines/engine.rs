use std::sync::Arc;
pub struct Payload<const N: usize>([u64; N]);
impl<const N: usize> Drop for Payload<N> {
    #[inline(never)]
    fn drop(&mut self) {
        black_box((|_: &mut Self| {}) as fn(&mut Self))(self)
    }
}
#[repr(u64)]
pub enum Kind {
    A,
    B,
}
pub struct Summary([u64; 137], Kind);
impl Drop for Summary {
    #[inline(never)]
    fn drop(&mut self) {
        black_box((|_: &mut Self| {}) as fn(&mut Self))(self)
    }
}
pub struct Engine<const N: usize> {
    payload: Box<Payload<N>>,
    handle: Arc<boundary::Shared>,
    summary: Summary,
    words: [u32; 6],
}
pub type State = model::RwLock<Engine<{ 0x4e38 / 8 }>>;
pub type Slow = Engine<{ 0x42c8 / 8 }>;

// Both payloads are behind a Box. Their extents affect deallocation,
// while the storage passed into the lock constructors stays the same.
const _: () = {
    assert!(size_of::<Slow>() == 0x478 && size_of::<State>() == 0x480);
    assert!(offset_of!(Slow, summary) == 0);
    assert!(offset_of!(Slow, payload) == 0x450 && offset_of!(Slow, handle) == 0x458);
};
