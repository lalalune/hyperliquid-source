//! Drop-only reconstruction. External Rust calls mark opaque and potentially unwinding boundaries.
#![allow(dead_code)]
use std::future::Future;
use std::sync::Arc;
use up::*;
struct Inbox(Arc<Queue>);
pub struct Receiver(Inbox, Arc<Counter>, [u64; 2]);
extern "Rust" {
    fn close_inbox(receiver: &mut Inbox);
}
impl Drop for Inbox {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { close_inbox(self) }
    }
}
pub struct Stores(Arc<Tx>, Arc<Block>);
#[no_mangle]
pub fn teardown(rx: Receiver, store: Stores, rxs: &mut Vec<Receiver>, stores: &mut Vec<Stores>) {
    rxs.clear();
    stores.clear();
    drop((rx, store))
}
pub enum Update {
    Tx([u8; 39], Arc<Tx>),
    Block([u8; 39], Arc<Block>),
}
extern "Rust" {
    fn poll_queue(
        queue: &mut Inbox,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Update>>;
    fn apply(stores: &Stores, owner: &Owner, gate: &mut Gate, item: Update);
}
// The constructor stores 60.0 and zero. Only the 24-byte layout matters here.
#[cfg(not(short_gate))]
#[repr(C)]
pub struct Gate(f64, u32, [u32; 3]);
#[cfg(short_gate)]
pub struct Gate(f64, u32);
impl Inbox {
    async fn recv(&mut self) -> Option<Update> {
        std::future::poll_fn(|cx| unsafe { poll_queue(self, cx) }).await
    }
}
impl Receiver {
    async fn recv(&mut self) -> Option<Update> {
        let update = self.0.recv().await?;
        self.1.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        Some(update)
    }
}
#[no_mangle]
pub fn worker(
    mut rx: Receiver,
    stores: Stores,
    owner: Arc<Owner>,
    mut gate: Gate,
) -> Box<dyn Future<Output = ()>> {
    Box::new(async move {
        while let Some(item) = rx.recv().await {
            unsafe { apply(&stores, &owner, &mut gate, item) }
        }
    })
}
