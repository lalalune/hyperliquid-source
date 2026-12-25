use std::sync::Arc;
pub struct Msg(pub Arc<String>, pub u64, pub u32);
#[repr(C)] pub struct Mc(pub Arc<String>, pub u64, pub u32);
pub struct Mt(pub Arc<String>, pub (u64, u32));
pub struct Mh(pub Arc<String>, pub u64, pub u16, pub u16);
pub struct Mf(pub Arc<String>, pub u64, pub f32);
pub struct Mo(pub Arc<String>, pub u32, pub u32, pub u32);
pub struct Md(pub Arc<String>, pub std::time::Duration);
pub struct Mi(pub Arc<String>, pub std::time::Instant);
pub struct Mz(pub Arc<String>, pub u64, pub char);
pub struct Mn(pub Arc<String>, pub u64, pub std::num::NonZeroU32);
pub struct Mu(pub Arc<String>, pub u64, pub std::cell::Cell<u32>);
pub struct Ma(pub Arc<String>, pub u64, pub std::sync::atomic::AtomicU32);
pub struct Mv(pub Arc<String>, pub std::cell::Cell<u64>, pub u32);
pub enum Me { A(Arc<String>, u64, u32) }

#[inline(never)]
pub fn make(s: String, a: u64) -> Msg { Msg(Arc::new(s), a, a as u32) }

#[inline(never)]
pub fn release(m: Msg) { drop(m) }
