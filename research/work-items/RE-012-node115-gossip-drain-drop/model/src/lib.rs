//! Compile-only cancellation probe. CachePair and payload follow runtime-high-cache-pair.
#![forbid(unsafe_code)]
#[path = "../../../RE-012-node115-runtime-high-nv-reject/model/src/lib.rs"]
pub mod payload;
use payload::{Body, Row};
use std::sync::Arc;
pub struct CachePair(pub Arc<Body>, pub Arc<Vec<Row>>);
#[inline(never)]
pub fn pin_pair() -> *const () {
    std::ptr::drop_in_place::<CachePair> as *const ()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn owners_follow_cache_pair_order() {
        assert_eq!(std::mem::size_of::<CachePair>(), 16);
        assert_eq!(std::mem::offset_of!(CachePair, 0), 0);
        assert_eq!(std::mem::offset_of!(CachePair, 1), 8);
        assert_eq!(std::mem::size_of::<Body>() + 16, 0x368);
        assert_eq!(std::mem::size_of::<Row>(), 40);
    }
}

use std::{future::Future, hint::black_box};
#[allow(dead_code)]
enum Subscription {
    First(Arc<Body>),
    Second(Arc<Vec<Row>>),
}
async fn send(pairs: Vec<CachePair>, ctx: [u64; 6]) {
    // The inner owners and timer are stand-ins. Only the outer drop is compared for credit.
    let payload = black_box([0u64; 29]);
    let subscriber = if black_box(false) {
        Subscription::First(pairs[0].0.clone())
    } else {
        Subscription::Second(pairs[0].1.clone())
    };
    let timer = black_box(None::<Box<dyn Send>>);
    std::future::pending::<()>().await;
    black_box((pairs, ctx, payload, subscriber, timer));
}
fn combine(pair: CachePair, rest: [u64; WORDS]) -> Vec<CachePair> {
    black_box(rest);
    vec![pair]
}
#[repr(C)]
struct Message(u64, CachePair);
#[cfg(feature = "wider")]
const WORDS: usize = 14;
#[cfg(not(feature = "wider"))]
const WORDS: usize = 13;
async fn batch(key: Message, rest: [u64; WORDS]) {
    send(combine(key.1, rest), [key.0; 6]).await;
}
fn keep<F: Future>(_: impl FnOnce(Message, [u64; WORDS]) -> F) {
    black_box(std::ptr::drop_in_place::<F> as *const ());
    black_box(F::poll as *const ());
    black_box(std::mem::size_of::<F>());
}
#[inline(never)]
pub fn pin_batch() {
    keep(batch);
}
async fn acquire(_request: Vec<u8>) -> Vec<CachePair> {
    let a = black_box(None::<Box<dyn Send>>);
    let b = black_box(None::<Box<dyn Send>>);
    let c = black_box(None::<Box<dyn Send>>);
    std::future::pending::<()>().await;
    black_box((a, b, c));
    black_box(Vec::new())
}

mod drain_path {
    use super::*;
    async fn drain() {
        let request = black_box(Vec::new());
        let pairs = acquire(request).await;
        if black_box(pairs.is_empty()) {
            return;
        }
        let mut entries = pairs.into_iter();
        let state = black_box([0u64; 13]);
        while entries.len() > 0 {
            batch(Message(state[0], entries.next().unwrap()), [0; WORDS]).await;
            std::future::pending::<()>().await;
        }
        black_box(state);
    }
    #[inline(never)]
    pub fn pin_drain() {
        fn retain<F: Future>(_: F) {
            black_box(std::ptr::drop_in_place::<F> as *const ());
            black_box(F::poll as *const ());
        }
        retain(drain());
    }
}
pub use drain_path::pin_drain;
