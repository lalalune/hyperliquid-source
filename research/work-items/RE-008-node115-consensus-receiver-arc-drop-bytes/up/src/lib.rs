//! Upstream crate: owns the message type M (64 bytes), the Arc payload Y and the channel constructor.
use std::sync::Arc;
use tokio::sync::mpsc;
pub struct Y { pub v: std::sync::atomic::AtomicU64 }
pub struct M { pub a: [u64; 7], pub v: Vec<u8> }
pub fn chan() -> (mpsc::UnboundedSender<M>, mpsc::UnboundedReceiver<M>) { mpsc::unbounded_channel() }
pub fn ky(a: Arc<Y>) -> usize { let n = a.v.load(std::sync::atomic::Ordering::Relaxed) as usize; drop(a); n }
pub fn ktx(t: mpsc::UnboundedSender<M>) -> bool { let c = t.is_closed(); drop(t); c }
