//! Stand-in for the crate that owns the maintenance dispatch 0x4d98c40.
use std::sync::Arc;
pub struct Shared { pub a: String, pub b: Vec<u64> }
unsafe extern "Rust" { fn opaque(p: *const u8, f: bool); }
#[inline(never)]
pub fn maintain(s: Arc<Shared>, f: bool) { unsafe { opaque(&*s as *const Shared as *const u8, f) } }
/// Another thread with the same result type, so that the shared std code already exists here.
#[inline(never)]
pub fn other(n: u64) { std::thread::spawn(move || unsafe { opaque(n as *const u8, true) }); }
