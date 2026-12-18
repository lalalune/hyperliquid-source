#[allow(dead_code)]
#[path = "observers.rs"]
pub mod observers;

use node115_base::{daily_liner::DailyLiner, l1_map::L1Map};
use observers::Tail;
use std::sync::Arc;

#[repr(C)]
pub struct Lock<T>(pub u64, pub T, pub up::Registered, pub Tail);
#[repr(C)]
pub struct Prefix<T>(
    pub Vec<[u8; 32]>,
    pub u64,
    pub L1Map<[u8; 32], T>,
    pub [u64; 2],
);
#[repr(C)]
pub struct Other(pub [u64; 44], pub Vec<u8>);
pub type A = Lock<Prefix<Arc<Vec<u8>>>>;
pub type B = Lock<Prefix<Other>>;
pub type C = observers::Root<observers::Routes>;
pub type Subs = observers::Root<observers::Subs>;
pub type Hash = Lock<rustc_hash::FxHashMap<[u8; 32], u64>>;
#[repr(C)]
pub struct D(pub u64, pub DailyLiner);
#[repr(C)]
pub struct Name(pub String, pub [u64; 2]);
pub type Out = tokio::sync::mpsc::UnboundedSender<messages::Message>;
pub fn release(
    a: Arc<A>,
    b: Arc<B>,
    c: Arc<C>,
    d: Arc<D>,
    n: Arc<Name>,
    s: Arc<Subs>,
    h: Arc<Hash>,
) {
    drop((a, b, c, d, n, s, h))
}
