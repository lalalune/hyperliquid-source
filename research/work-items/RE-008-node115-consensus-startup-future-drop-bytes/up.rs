//! MIT. Upstream crate: Arc payloads whose drop_slow can unwind (Box<dyn Any>), used here so the
//! downstream drop glue calls Arc::drop_slow through the GOT.
use std::sync::Arc;
pub struct W { pub f: Box<dyn std::any::Any + Send + Sync> }
pub fn kw(a: Arc<W>) -> usize { let n = a.f.is::<u64>() as usize; drop(a); n }
pub struct W2 { pub f: Box<dyn std::any::Any + Send + Sync>, pub n: u64 }
pub fn kw2(a: Arc<W2>) -> usize { let n = a.f.is::<u64>() as usize + a.n as usize; drop(a); n }
