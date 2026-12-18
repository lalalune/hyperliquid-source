//! MIT. Separate crate to retain distinct out-of-line Arc slow paths.
use std::sync::Arc;
pub struct Channel<const N: usize>(pub Box<dyn Send + Sync>, pub [u64; N]);
pub type Port<const N: usize> = Arc<Channel<N>>;
pub fn consume(a: Port<1>, b: Port<2>, c: Port<3>) {
    drop((a, b, c))
}
