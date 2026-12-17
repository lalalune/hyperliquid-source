//! Upstream crate: Arc payload types W, Y and V and one user of each, so the downstream drop glue calls their Arc::drop_slow through the GOT.
use std::sync::Arc;
pub struct Y { pub v: std::sync::atomic::AtomicU64 }
pub fn ky(a: Arc<Y>) -> usize { let n = a.v.load(std::sync::atomic::Ordering::Relaxed) as usize; drop(a); n }
pub struct W { pub f: Box<dyn std::any::Any + Send + Sync> }
pub fn kw(a: std::sync::Arc<W>) -> usize { let n = a.f.is::<u64>() as usize; drop(a); n }
pub struct V { pub v: std::sync::atomic::AtomicU32 }
pub fn kv(a: std::sync::Arc<V>) -> usize { let n = a.v.load(std::sync::atomic::Ordering::Relaxed) as usize; drop(a); n }
pub struct U { pub v: [u64; 5] }
impl Drop for U { #[inline(never)] fn drop(&mut self) { if std::hint::black_box(self.v[0]) == 7 { panic!("u") } } }
pub fn ku(x: U) -> u64 { let n = x.v[0]; drop(x); n }
pub struct W2 { pub f: Box<dyn std::any::Any + Send + Sync>, pub n: u64 }
pub fn kw2(a: std::sync::Arc<W2>) -> usize { let n = a.f.is::<u64>() as usize + a.n as usize; drop(a); n }
pub struct Wv { pub v: Vec<u8>, pub x: [u64; 3] }
impl Drop for Wv { #[inline(never)] fn drop(&mut self) { if std::hint::black_box(self.x[0]) == 7 { panic!("wv") } } }
pub fn kwv(w: Wv) -> usize { let n = w.v.len(); drop(w); n }

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
