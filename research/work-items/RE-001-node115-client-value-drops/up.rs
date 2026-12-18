//! RE-001 #3929. Compile-only sender and collection layout probe. MIT.
use std::sync::{Arc, atomic::AtomicU64};
use tokio::sync::mpsc::UnboundedSender;
pub struct Count(pub AtomicU64);
#[repr(C)]
pub struct Item(pub std::num::NonZeroU32, pub u64, pub Arc<Vec<u8>>);
pub struct Other(pub Arc<Vec<u8>>);
pub fn first(t: UnboundedSender<Item>, c: Arc<Count>) {
    drop((t, c));
}
pub fn second(t: UnboundedSender<Other>) {
    drop(t);
}
#[inline(never)]
pub fn collect(rx: tokio::sync::mpsc::UnboundedReceiver<Item>) {
    drop(rx)
}
#[inline(never)]
pub fn release(x: Arc<Vec<u8>>) {
    drop(x);
}
