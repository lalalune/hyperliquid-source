//! Upstream crate: the consensus link types (layouts as in RE-008-node115-consensus-identity-batch-18
//! messages.rs), the channel constructors and users that drop each sender and counter here, so the
//! Arc drop_slow functions the downstream drop glue calls are reached through the GOT.
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;
pub type Bytes = Arc<Vec<u8>>;
pub struct Body(pub [u64; 4]);
pub struct Row(pub [u64; 4]);
/// A frame: one buffer, or a body with its rows. 16 bytes.
pub enum Frame { Plain(Bytes), Split(Arc<Body>, Arc<Vec<Row>>) }
/// A value behind a number that is never zero.
#[repr(C)]
pub struct Numbered<T>(pub NonZeroU32, pub u64, pub T);
/// One end of a channel together with a shared counter.
pub struct Counted<S> { pub end: S, pub counter: Arc<AtomicU64> }
/// Senders of a connection: numbered frames and plain frames.
#[repr(C)]
pub struct Links {
    pub numbered: Counted<mpsc::UnboundedSender<Numbered<Frame>>>,
    pub fixed: [u64; 3],
    pub plain: Counted<mpsc::UnboundedSender<Frame>>,
}
pub fn chan_f() -> (mpsc::UnboundedSender<Frame>, mpsc::UnboundedReceiver<Frame>) { mpsc::unbounded_channel() }
pub fn chan_n() -> (mpsc::UnboundedSender<Numbered<Frame>>, mpsc::UnboundedReceiver<Numbered<Frame>>) { mpsc::unbounded_channel() }
pub fn kn(t: mpsc::UnboundedSender<Numbered<Frame>>) -> bool { let c = t.is_closed(); drop(t); c }
pub fn kf(t: mpsc::UnboundedSender<Frame>) -> bool { let c = t.is_closed(); drop(t); c }
pub fn kc(a: Arc<AtomicU64>) -> usize { let n = a.load(Ordering::Relaxed) as usize; drop(a); n }
