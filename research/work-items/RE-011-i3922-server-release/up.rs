use std::{hint::black_box, sync::Arc};
pub struct Handle<const N: usize>(pub [u64; N]);
impl<const N: usize> Drop for Handle<N> {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
        if black_box(false) {
            panic!()
        }
    }
}
pub fn release(a: Arc<Handle<1>>, b: Arc<Handle<2>>, c: Arc<Handle<3>>) {
    drop((a, b, c))
}
pub fn release_extra(x: Arc<Handle<4>>) {
    drop(x)
}
