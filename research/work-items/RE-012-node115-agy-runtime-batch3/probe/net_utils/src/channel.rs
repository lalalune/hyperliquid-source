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

/// Only `Closed` is built here. The target returns 5 for success, so there are five errors.
#[derive(Debug, Clone, Copy)]
#[repr(u8)]
pub enum SendError {
    Closed,
    Unknown1,
    Unknown2,
    Unknown3,
    Unknown4,
}

pub fn channel<T>(label: &'static str, limit: u64) -> (Sender<T>, Receiver<T>) {
    let (tx, rx) = unbounded_channel();
    let count = Arc::new(AtomicU64::new(0));
    (Sender { tx, count: count.clone(), label, limit }, Receiver { rx, count, label })
}

impl<T> Sender<T> {
    #[track_caller]
    pub fn send(&self, item: T) -> Result<(), SendError> {
        self.count.fetch_add(1, Relaxed);
        match self.tx.send(item) {
            Ok(()) => Ok(()),
            Err(item) => {
                drop(item);
                self.count.fetch_sub(1, Relaxed);
                Err(SendError::Closed)
            }
        }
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

impl<T> Clone for Sender<T> {
    fn clone(&self) -> Self {
        Self {
            tx: self.tx.clone(),
            count: self.count.clone(),
            label: self.label,
            limit: self.limit,
        }
    }
}
