//! MIT-licensed sender layout reused from RE-008-node115-consensus-sender-arc-drop-bytes.
//! The 64-byte message and atomic payload are placeholders established for that callee.
use std::sync::Arc;
use tokio::sync::mpsc;

pub struct Y {
    pub v: std::sync::atomic::AtomicU64,
}

pub struct M {
    pub a: [u64; 7],
    pub v: Vec<u8>,
}

pub fn chan() -> (mpsc::UnboundedSender<M>, mpsc::UnboundedReceiver<M>) {
    mpsc::unbounded_channel()
}

pub fn ky(value: Arc<Y>) -> usize {
    let number = value.v.load(std::sync::atomic::Ordering::Relaxed) as usize;
    drop(value);
    number
}

pub fn ktx(sender: mpsc::UnboundedSender<M>) -> bool {
    let closed = sender.is_closed();
    drop(sender);
    closed
}
