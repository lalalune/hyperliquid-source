//! RPC store cleanup layout witnesses. Header adapted from MIT RE-001-node115-foundation-header-index.
#![allow(dead_code)]
extern crate payload;
include!("alloc.rs");
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub type Address = [u8; 20];
pub type Digest = [u8; 32];
pub struct Signature {
    pub r: [u64; 4],
    pub s: [u64; 4],
    pub v: u8,
}
pub struct TimeoutSignature {
    pub round: u64,
    pub signature: Signature,
}

#[repr(C)]
pub struct Qc {
    pub signatures: L1Map<Address, Signature>,
    pub rounds: [u64; 5],
    pub block: Digest,
}
#[repr(C)]
pub struct Tc {
    pub high_qc: Qc,
    pub signatures: L1Map<Address, TimeoutSignature>,
    pub round: u64,
}
pub enum Parent {
    Qc(Qc),
    Tc { tc: Tc, extra: Option<Qc> },
}
#[repr(C)]
pub struct Header {
    pub transactions: Vec<Digest>,
    pub parent: Parent,
    pub fixed: [u64; 13],
}
#[repr(C)]
pub struct Index<V> {
    keys: VecDeque<Digest>,
    map: L1Map<Digest, V>,
    extra: [u64; 2],
}
#[repr(C)]
pub struct Shared<V> {
    counts: [usize; 2],
    lock: u64,
    index: Index<V>,
    token: Token,
    tail: Tail,
}
pub struct Token([u64; 5]);
extern "Rust" {
    fn release(t: &mut Token);
    fn finish(t: &mut Tail);
}
impl Drop for Token {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { release(self) }
    }
}
pub struct Tail([u64; 85]);
impl Drop for Tail {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { finish(self) }
    }
}
const _: () = {
    assert!(size_of::<Shared<Header>>() == 0x338);
    assert!(size_of::<Shared<Arc<Vec<u8>>>>() == 0x338);
    assert!(size_of::<(Digest, Header)>() == 408);
    assert!(size_of::<(Digest, Arc<Vec<u8>>)>() == 40);
};
#[no_mangle]
pub fn cleanup() {
    std::hint::black_box(std::ptr::drop_in_place::<Shared<Header>> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<Shared<Arc<Vec<u8>>>> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<BTreeMap<Digest, Arc<Vec<u8>>>> as *const ());
    std::hint::black_box(
        std::ptr::drop_in_place::<std::collections::btree_map::IntoIter<Digest, Header>>
            as *const (),
    );
}
