//! Reader of the profiled lock whose value holds a record pointer: set membership over a chain configuration map.
use crate::lock::{Id, Lock, Site, scope};
use std::collections::BTreeSet;
use std::hint::black_box;

/// Record reached through the protected value. Only the chain byte (+0x170a) and the captured member (+0x18f8) are used.
#[repr(C)]
pub struct Record {
    pub opaque: [u8; 0x170a],
    pub chain: u8,
    pub gap: [u8; 0x18f8 - 0x170b],
    pub own: [u8; 20],
}
/// 0x470-byte protected value with the record pointer at +0x450.
#[repr(C)]
pub struct Engine {
    pub opaque: [u64; 0x8a],
    pub record: &'static Record,
    pub tail: [u64; 3],
}
const _: () = assert!(std::mem::size_of::<Engine>() == 0x470);

/// Stand-in for the out-of-line BTreeSet<[u8; 20]>::from_iter instance 0x451d7f0 (iterator passed by pointer).
#[inline(never)]
pub fn collect_set<I: Iterator<Item = [u8; 20]>>(it: I) -> BTreeSet<[u8; 20]> {
    it.collect()
}

#[inline(never)]
pub fn r_4fc3dc0(id: &Id, l: &Lock<Engine>, key: &[u8; 20], site: &Site) -> bool {
    scope(id, move || {
        let lock = l;
        let key = key;
        let site = *site;
        let allow = lock.enabled;
        lock.timed(allow, &site, move |g| {
            let rec = g.record;
            let own = &rec.own;
            let set = collect_set(sampler::chain_config(rec.chain).map.iter().filter(move |(k, _)| *k != own).map(|(k, _)| *k));
            set.contains(key)
        })
    })
}

/// Second consumer of the set type (a never-inlined into_iter().collect()), so its drop is inlined as in the node.
#[inline(never)]
pub fn listed(set: BTreeSet<[u8; 20]>) -> Vec<[u8; 20]> {
    set.into_iter().collect()
}

/// 0x38-byte protected value of the relay lock; only its address reaches the delivery call.
#[repr(C)]
pub struct Peers(pub [u64; 7]);
/// 0x178-byte message passed by reference to the encoder.
pub struct Msg(pub [u64; 0x2f]);

/// Stand-in for the net_utils tcp/write.rs outlined encode wrapper 0x58610b0 (sret Vec, value, blocking, description).
#[inline(never)]
pub fn encode<E>(value: &E, blocking: bool, description: &str) -> Vec<u8> {
    let b = black_box((value as *const E, blocking, description));
    vec![b.2.len() as u8]
}
/// Stand-in for the delivery 0x57e77f0 (protected value, 20-byte key by value, message Arc).
#[inline(never)]
pub fn deliver(peers: &Peers, key: [u8; 20], msg: std::sync::Arc<Vec<u8>>) {
    black_box((peers, key, msg));
}
#[inline]
fn frame<E>(value: &E, description: &str) -> std::sync::Arc<Vec<u8>> {
    std::sync::Arc::new(encode(value, false, description))
}

#[inline(never)]
pub fn r_4fc92c0(id: &Id, l: &Lock<Peers>, key: &[u8; 20], msg: &Msg, description: &String, site: &Site) {
    scope(id, move || {
        let lock = l;
        let key = key;
        let msg = msg;
        let description = description;
        let site = *site;
        let allow = lock.enabled;
        lock.timed(allow, &site, move |g| deliver(g, *key, frame(msg, description)))
    })
}

pub fn keep() {
    black_box(r_4fc3dc0 as *const ());
    black_box(listed as *const ());
    black_box(r_4fc92c0 as *const ());
}
