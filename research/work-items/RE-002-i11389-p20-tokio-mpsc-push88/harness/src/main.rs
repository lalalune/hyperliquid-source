//! RE-002 #11389 p20 (project-authored, MIT): tokio 1.53.1 bounded mpsc send of an 88-byte message stand-in for the
//! node #115 instance of list::Tx::push at 0x581a2d0 (32 slots of 0x58 bytes, message drop out of line).
use core::hint::black_box;
use std::sync::Arc;
use tokio::sync::mpsc;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// 40 bytes, an Arc at +0x20.
pub struct E40 {
    pub a: [u64; 4],
    pub arc: Arc<u64>,
}

/// 88 bytes: Vec<E40> at +0, then 64 bytes without drop glue.
pub struct M88 {
    pub v: Vec<E40>,
    pub rest: [u64; 8],
}

#[inline(never)]
async fn send88(tx: &mpsc::Sender<M88>, n: u64) {
    let _ = tx.send(M88 { v: vec![E40 { a: [n; 4], arc: Arc::new(n) }], rest: [n; 8] }).await;
}

#[inline(never)]
fn try88(tx: &mpsc::Sender<M88>, n: u64) {
    let _ = tx.try_send(M88 { v: Vec::new(), rest: [n; 8] });
}

fn main() {
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
    let n = black_box(std::env::args().count() as u64);
    let (tx, mut rx) = mpsc::channel::<M88>(5000);
    try88(&tx, n);
    rt.block_on(async move {
        send88(&tx, n).await;
        black_box(rx.recv().await.map(|m| m.rest[0]));
    });
}
