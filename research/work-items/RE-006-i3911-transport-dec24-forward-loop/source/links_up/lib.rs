//! MIT-licensed channel layouts reused from RE-008-node115-consensus-links-drop-bytes.
//! They are layout evidence for the separately registered Links callee, not new target claims.
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;

mod fill;

/// Keeps the stand-in users of the channel; see fill.rs.
pub fn fill() {
    fill::queues::keep();
}

pub type Bytes = Arc<Vec<u8>>;
pub struct Body(pub [u64; 4]);
pub struct Row(pub [u64; 4]);
pub enum Frame {
    Plain(Bytes),
    Split(Arc<Body>, Arc<Vec<Row>>),
}

#[repr(C)]
pub struct Numbered<T>(pub NonZeroU32, pub u64, pub T);

pub struct Counted<S> {
    pub end: S,
    pub counter: Arc<AtomicU64>,
}

#[repr(C)]
pub struct Links {
    pub numbered: Counted<mpsc::UnboundedSender<Numbered<Frame>>>,
    pub fixed: [u64; 3],
    pub plain: Counted<mpsc::UnboundedSender<Frame>>,
}

pub fn chan_f() -> (mpsc::UnboundedSender<Frame>, mpsc::UnboundedReceiver<Frame>) {
    mpsc::unbounded_channel()
}

pub fn chan_n() -> (
    mpsc::UnboundedSender<Numbered<Frame>>,
    mpsc::UnboundedReceiver<Numbered<Frame>>,
) {
    mpsc::unbounded_channel()
}

pub fn kn(t: mpsc::UnboundedSender<Numbered<Frame>>) -> bool {
    let closed = t.is_closed();
    drop(t);
    closed
}

pub fn kf(t: mpsc::UnboundedSender<Frame>) -> bool {
    let closed = t.is_closed();
    drop(t);
    closed
}

pub fn kc(counter: Arc<AtomicU64>) -> usize {
    let value = counter.load(Ordering::Relaxed) as usize;
    drop(counter);
    value
}

/// Counts the frame, offers it to the plain link and takes the count back if the link is closed.
pub fn publish(plain: &Counted<mpsc::UnboundedSender<Frame>>, item: Bytes) -> bool {
    plain.counter.fetch_add(1, Ordering::Relaxed);
    let sent = plain.end.send(Frame::Plain(item)).is_ok();
    if !sent {
        plain.counter.fetch_sub(1, Ordering::Relaxed);
    }
    sent
}
