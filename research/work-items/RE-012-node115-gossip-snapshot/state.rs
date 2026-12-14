//! RE-012. Native layout experiment for the ClientBlock greeting cache at 0x4fbac40.
use std::{collections::VecDeque, sync::Arc};
pub struct Signature {
    pub limbs: [u64; 8],
    pub recovery: u8,
}
pub struct Fixed {
    pub a: u64,
    pub b: u64,
    pub bytes: [u8; 2048],
}
pub enum Map {
    Tree(std::collections::BTreeMap<[u8; 20], Signature>),
    Ring(VecDeque<([u8; 20], Signature)>),
}
pub enum Detail {
    Signatures {
        first: [u8; 32],
        left: Vec<Signature>,
        right: Vec<Signature>,
        last: [u8; 32],
    },
    Maps {
        first: [u8; 32],
        left: Map,
        right: Map,
        last: [u8; 32],
    },
    Fixed(Box<[Fixed; 3]>),
}
pub enum Greeting {
    Kind0 {
        blob: Vec<u8>,
        height: u64,
        hash: Detail,
    },
    Kind1 {
        field0: u64,
        field1: u64,
        field2: u64,
    },
    Kind2,
    Kind3,
    Kind4,
    Kind5,
}

// The two owning fields reflect the +0 and +0x20 portions of the cache.
pub struct Cached {
    pub greeting: Arc<Greeting>,
    pub source: (String, u64),
}

pub type Reply = (Arc<Greeting>, Option<(String, u64)>);

const _: () = assert!(std::mem::size_of::<Greeting>() == 0xa0);
const _: () = assert!(std::mem::size_of::<Option<Cached>>() == 0x28);
const _: () = assert!(std::mem::size_of::<Reply>() == 0x28);

#[inline(never)]
fn compute(cache: &Option<Cached>) -> Reply {
    match cache {
        None => (Arc::new(Greeting::Kind2), None),
        Some(item) => (
            Arc::clone(&item.greeting),
            Some((item.source.0.clone(), item.source.1)),
        ),
    }
}

// Keep the internal Rust function reachable across ThinLTO.
#[no_mangle]
pub fn load(dst: &mut Option<Reply>, cache: &Option<Cached>) {
    *dst = Some(compute(cache));
}
