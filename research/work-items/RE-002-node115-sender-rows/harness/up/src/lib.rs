//! Message types whose channels are also released by an upstream crate.
use std::sync::{Arc, atomic::AtomicU64};
use tokio::sync::mpsc::{Receiver, Sender, UnboundedReceiver, UnboundedSender};
pub struct Item(pub std::num::NonZeroU32, pub u64, pub Arc<Vec<u8>>);
pub struct Other(pub Arc<Vec<u8>>);
pub struct Reply(pub Arc<Vec<u8>>, pub u64);
#[inline(never)]
pub fn first(t: UnboundedSender<Item>, r: UnboundedReceiver<Item>, c: Arc<AtomicU64>) {
    drop((t, c, r));
}
#[inline(never)]
pub fn second(t: UnboundedSender<Other>, r: UnboundedReceiver<Other>) {
    drop((t, r));
}
#[inline(never)]
pub fn third(t: Sender<Reply>, r: Receiver<Reply>) {
    drop((t, r));
}
