//! Stand-in for the crate that owns the thread bodies. `load` is the closure 0x4d99190: `NodeError`
//! is the recovered #115 type and rmp-serde is the real crate. The other bodies are opaque.
use std::sync::Arc;
pub struct Shared { pub a: String, pub b: Vec<u64> }
unsafe extern "Rust" { fn opaque(p: *const u8, f: bool); }
#[inline(never)]
pub fn maintain(s: Arc<Shared>, f: bool) { unsafe { opaque(&*s as *const Shared as *const u8, f) } }
/// Another thread with the same result type, so that the shared std code already exists here.
#[inline(never)]
pub fn other(n: u64) { std::thread::spawn(move || unsafe { opaque(n as *const u8, true) }); }

pub use error::NodeError;
use serde::Deserialize;
use std::collections::BTreeMap;
/// Stand-in contents. #115 decodes a 0x27a8-byte exchange state here.
#[derive(Deserialize)]
pub struct Exchange {
    pub a: Vec<String>,
    pub b: BTreeMap<u64, String>,
    pub c: BTreeMap<u64, Vec<String>>,
    pub d: Vec<Option<Box<Exchange>>>,
    pub e: Vec<Vec<u64>>,
    pub f: [u64; 8],
}
#[derive(Deserialize)]
pub struct AbciState { pub exchange: Box<Exchange> }
/// A tuple, not a struct: rustc would move the byte vector of a struct to the front.
pub type Loaded = (Result<AbciState, NodeError>, Vec<u8>);
/// MessagePack with a nesting limit of 32.
pub fn from_slice<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, rmp_serde::decode::Error> {
    let mut de = rmp_serde::Deserializer::from_read_ref(bytes);
    de.set_max_depth(32);
    T::deserialize(&mut de)
}
#[inline(never)]
pub fn upload(p: String, a: u64, b: u64) { unsafe { opaque(p.as_ptr(), a == b) } }
#[inline(never)]
pub fn copy(p: String, q: String) { unsafe { opaque(p.as_ptr(), q.len() == 3) } }
#[inline(never)]
pub fn forever(s: Arc<Shared>) -> ! { loop { unsafe { opaque(&*s as *const Shared as *const u8, true) } } }
/// Stand-in with the same types, for the copies of the std code in `engine`.
#[inline(never)]
pub fn give_back(bytes: Vec<u8>) -> Loaded { (Err(NodeError::ThreadJoin), bytes) }
/// The thread body 0x4d99190. It decodes the state and hands the input back. The decoder's own error
/// is dropped.
#[inline(never)]
pub fn decode_thread(bytes: Vec<u8>) -> std::thread::JoinHandle<Loaded> {
    std::thread::spawn(move || (from_slice(&bytes).map_err(|_| NodeError::AbciStateDeserialize), bytes))
}

/// Other owners of the same types, so their release code stays out of line as in #115.
#[inline(never)] pub fn errors(v: Vec<NodeError>) { drop(v) }
#[inline(never)] pub fn set_error(v: &mut NodeError, w: NodeError) { *v = w }
#[inline(never)] pub fn results(v: Vec<Result<u64, NodeError>>) { drop(v) }
#[inline(never)] pub fn states(v: Vec<Box<Exchange>>) { drop(v) }
#[inline(never)] pub fn set_state(v: &mut Box<Exchange>, w: Box<Exchange>) { *v = w }
#[inline(never)] pub fn state(v: Option<AbciState>) { drop(v) }
#[inline(never)] pub fn io(e: std::io::Error) -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) }
#[cfg(forever)]
#[inline(never)]
pub fn other_forever(n: u64) { std::thread::spawn(move || -> ! { loop { unsafe { opaque(n as *const u8, true) } } }); }
