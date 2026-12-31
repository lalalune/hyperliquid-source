use std::future::Future;
use std::pin::Pin;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
#[repr(C)]
pub struct Input {
    end: mpsc::UnboundedReceiver<Vec<u8>>,
    counter: Arc<AtomicU64>,
    extra: [u64; 2],
}
#[repr(C)]
pub struct Pair<T> {
    numbered: Output<Numbered<T>>,
    plain: Output<T>,
}
impl Input {
    async fn next(&mut self) -> Option<Vec<u8>> {
        let item = self.end.recv().await;
        if item.is_some() {
            self.counter.fetch_sub(1, Ordering::SeqCst);
        }
        item
    }
}
use chrono::{Duration, NaiveDateTime};
#[repr(C)]
pub struct Timed {
    stamp: NaiveDateTime,
    bytes: Arc<Vec<u8>>,
}

#[repr(C)]
pub struct Output<T> {
    end: mpsc::UnboundedSender<T>,
    count: Arc<AtomicU64>,
    extra: [u64; 3],
}

impl<T> Output<T> {
    fn send(&self, value: T) {
        self.count.fetch_add(1, Ordering::SeqCst);
        if self.end.send(value).is_err() {
            self.count.fetch_sub(1, Ordering::SeqCst);
        }
    }
}
