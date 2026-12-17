//! Upstream crate: Arc payload types, the 64-byte channel message and the channel constructor.
use std::sync::Arc;
use tokio::sync::mpsc;
pub struct A { pub v: Vec<u64>, pub pad: [u64; 100] }
pub struct B { pub v: Vec<u32>, pub pad: [u64; 100] }
pub struct C { pub s: String, pub t: String }
pub struct D { pub s: Vec<String>, pub pad: [u64; 20] }
pub struct Y { pub v: std::sync::atomic::AtomicU64 }
pub struct Z { pub v: Vec<u8> }
pub struct M { pub a: [u64; 7], pub v: Vec<u8> }
pub fn chan() -> (mpsc::UnboundedSender<M>, mpsc::UnboundedReceiver<M>) { mpsc::unbounded_channel() }
pub fn ka(a: Arc<A>) -> usize { let n = a.v.len(); drop(a); n }
pub fn kb(a: Arc<B>) -> usize { let n = a.v.len(); drop(a); n }
pub fn kc(a: Arc<C>) -> usize { let n = a.s.len(); drop(a); n }
pub fn kd(a: Arc<D>) -> usize { let n = a.s.len(); drop(a); n }
pub fn ky(a: Arc<Y>) -> usize { let n = a.v.load(std::sync::atomic::Ordering::Relaxed) as usize; drop(a); n }
pub fn kz(a: Arc<Z>) -> usize { let n = a.v.len(); drop(a); n }
