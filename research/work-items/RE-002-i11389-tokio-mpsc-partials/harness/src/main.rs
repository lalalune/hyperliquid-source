//! RE-002 #11389 (project-authored, MIT): tokio 1.53.1 mpsc senders and a std HashMap into_iter with element
//! types that are layout stand-ins for the node #115 instances (288-byte message with drop glue, 8-byte message,
//! 216-byte (key, value) element whose value has out-of-line drop glue).
use core::hint::black_box;
use std::collections::HashMap;
use tokio::sync::mpsc;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// 288 bytes, align 8, drop glue over several owned fields (stand-in for the 288-byte message of 0x14e2080 /
/// 0x16f6460, whose unwind path calls a 142-byte drop_in_place).
pub struct M288 {
    pub a: String,
    pub b: Vec<u64>,
    pub c: Option<Box<dyn core::any::Any + Send>>,
    pub d: String,
    pub e: Vec<String>,
    pub rest: [u64; 22],
}

/// 192 bytes, align 8, out-of-line Drop (stand-in for a map value).
pub struct V192 {
    pub d: [u64; 24],
}
impl Drop for V192 {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut self.d);
    }
}

#[inline(never)]
fn send288(tx: &mpsc::UnboundedSender<M288>, n: u64) {
    let _ = tx.send(M288 { a: String::new(), b: Vec::new(), c: None, d: n.to_string(), e: Vec::new(), rest: [n; 22] });
}

#[inline(never)]
fn send8(tx: &mpsc::UnboundedSender<Box<u64>>, n: u64) {
    let _ = tx.send(Box::new(n));
}

#[inline(never)]
fn drop288(tx: mpsc::UnboundedSender<M288>) {
    drop(black_box(tx));
}

#[inline(never)]
fn drop8(tx: mpsc::UnboundedSender<Box<u64>>) {
    drop(black_box(tx));
}

#[inline(never)]
fn map216(n: u64) -> u64 {
    let mut m: HashMap<[u8; 20], V192> = HashMap::new();
    for i in 0..n {
        m.insert([i as u8; 20], V192 { d: [i; 24] });
    }
    let mut s = 0;
    for (k, v) in m {
        s += k[0] as u64 + v.d[1];
        if s > black_box(7) {
            break;
        }
    }
    s
}

#[inline(never)]
async fn read_file(p: &'static str) -> usize {
    tokio::fs::read(p).await.map(|v| v.len()).unwrap_or(0)
}

fn main() {
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
    let n = black_box(std::env::args().count() as u64);
    let (tx, mut rx) = mpsc::unbounded_channel::<M288>();
    let (tx8, mut rx8) = mpsc::unbounded_channel::<Box<u64>>();
    send288(&tx, n);
    send8(&tx8, n);
    drop288(tx.clone());
    drop8(tx8.clone());
    black_box(map216(n));
    let (t3, r3) = mpsc::unbounded_channel::<Box<u64>>();
    hl_mpstub::release8(r3);
    drop8(t3);
    rt.block_on(async move {
        let h = tokio::spawn(read_file("/nonexistent"));
        black_box(rx.recv().await.map(|m| m.rest[0]));
        black_box(rx8.recv().await);
        black_box(h.await.ok());
    });
}
