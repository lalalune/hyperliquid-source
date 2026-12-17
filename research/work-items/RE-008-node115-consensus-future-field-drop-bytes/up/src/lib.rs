//! Upstream crate: Arc payload types W, Y and V and one user of each, so the downstream drop glue calls their Arc::drop_slow through the GOT.
use std::sync::Arc;
pub struct Y { pub v: std::sync::atomic::AtomicU64 }
pub fn ky(a: Arc<Y>) -> usize { let n = a.v.load(std::sync::atomic::Ordering::Relaxed) as usize; drop(a); n }
pub struct W { pub f: Box<dyn std::any::Any + Send + Sync> }
pub fn kw(a: std::sync::Arc<W>) -> usize { let n = a.f.is::<u64>() as usize; drop(a); n }
pub struct V { pub v: std::sync::atomic::AtomicU32 }
pub fn kv(a: std::sync::Arc<V>) -> usize { let n = a.v.load(std::sync::atomic::Ordering::Relaxed) as usize; drop(a); n }
