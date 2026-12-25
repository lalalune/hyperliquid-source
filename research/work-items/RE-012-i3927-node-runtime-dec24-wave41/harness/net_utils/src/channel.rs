use std::{fmt, sync::{atomic::{AtomicU64, Ordering::Relaxed}, Arc}};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};
pub struct Sender<T> { tx: UnboundedSender<T>, count: Arc<AtomicU64>, pub label: &'static str, pub limit: u64 }
pub struct Receiver<T> { pub rx: UnboundedReceiver<T>, pub count: Arc<AtomicU64>, pub label: &'static str }
#[derive(Debug, Clone, Copy)]
#[repr(u8)]
pub enum SendError { Unbounded, Oneshot, OneshotRecv, Full, Closed }
impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SendError::Unbounded => "Unbounded send error",
            SendError::Oneshot => "Oneshot send error",
            SendError::OneshotRecv => "Oneshot recv error",
            SendError::Full => "Bounded TrySend error: full",
            SendError::Closed => "Bounded TrySend error: closed",
        })
    }
}
pub fn channel<T>(label: &'static str, limit: u64) -> (Sender<T>, Receiver<T>) {
    let count = Arc::new(AtomicU64::new(0));
    let (tx, rx) = unbounded_channel();
    (Sender { tx, count: count.clone(), label, limit }, Receiver { rx, count, label })
}
impl<T> Sender<T> {
    pub fn is_closed(&self) -> bool { self.tx.is_closed() }
    pub fn send(&self, item: T) -> Result<(), SendError> {
        self.count.fetch_add(1, Relaxed);
        if self.tx.send(item).is_err() {
            self.count.fetch_sub(1, Relaxed);
            return Err(SendError::Unbounded);
        }
        Ok(())
    }
}
