//! net_utils/src/channel.rs: unbounded channels that count their queued items.
use std::sync::{
    atomic::{AtomicU64, Ordering::Relaxed},
    Arc,
};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

pub struct Sender<T> {
    tx: UnboundedSender<T>,
    count: Arc<AtomicU64>,
    pub label: &'static str,
    pub limit: u64,
}

pub struct Receiver<T> {
    rx: UnboundedReceiver<T>,
    count: Arc<AtomicU64>,
    pub label: &'static str,
}

/// The counter comes first: otherwise its allocation could unwind past a bare tokio receiver,
/// whose drop code would then have two users and stay out of the drop of `Receiver`.
pub fn channel<T>(label: &'static str, limit: u64) -> (Sender<T>, Receiver<T>) {
    let count = Arc::new(AtomicU64::new(0));
    let (tx, rx) = unbounded_channel();
    (Sender { tx, count: count.clone(), label, limit }, Receiver { rx, count, label })
}

impl<T> Sender<T> {
    pub fn send(&self, item: T) -> bool {
        self.count.fetch_add(1, Relaxed);
        let sent = self.tx.send(item).is_ok();
        if !sent {
            self.count.fetch_sub(1, Relaxed);
        }
        sent
    }
}

impl<T> Receiver<T> {
    pub async fn recv(&mut self) -> Option<T> {
        let item = self.rx.recv().await;
        if item.is_some() {
            self.count.fetch_sub(1, Relaxed);
        }
        item
    }
}
