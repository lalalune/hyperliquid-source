//! Layout witnesses for the five distinct upstream Arc slow paths. Payloads are unknown.
use std::sync::Arc;
pub struct Tx(pub Vec<u8>);
pub struct Block(pub Box<[u8]>);
pub struct Owner(pub String);
pub struct Queue(pub Vec<u64>);
pub type Counter = std::sync::atomic::AtomicU64;
pub fn release(a: Arc<Tx>, b: Arc<Block>, c: Arc<Owner>, d: Arc<Queue>, e: Arc<Counter>) {
    drop((a, b, c, d, e))
}
