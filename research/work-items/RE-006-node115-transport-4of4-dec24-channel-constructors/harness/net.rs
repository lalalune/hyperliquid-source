//! Metered unbounded channel of the node, as a model: names and payload types are stand-ins, the layouts are those of #115.
use std::sync::{Arc, atomic::AtomicUsize};
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
pub type Count = Arc<AtomicUsize>;
pub struct Tx<T>(pub UnboundedSender<T>, pub Count, pub &'static str, pub usize);
pub struct Rx<T>(pub UnboundedReceiver<T>, pub Count, pub &'static str);
#[inline(never)] pub fn pair<T>(name: &'static str, limit: usize) -> (Tx<T>, Rx<T>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let count = Arc::new(AtomicUsize::new(0));
    (Tx(tx, count.clone(), name, limit), Rx(rx, count, name))
}
#[inline(never)] pub fn fixed<T>(name: &'static str) -> (Tx<T>, Rx<T>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let count = Arc::new(AtomicUsize::new(0));
    (Tx(tx, count.clone(), name, 5000), Rx(rx, count, name))
}
/// A closure without captures behind a pointer: the one value of size 0 that is boxed in the unit of the constructors.
#[cfg(boxed)] #[inline(never)] pub fn hook<T>() -> Box<dyn Fn() + Send> { Box::new(|| { std::hint::black_box(size_of::<T>()); }) }
