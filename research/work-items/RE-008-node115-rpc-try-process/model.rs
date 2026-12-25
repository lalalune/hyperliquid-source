use std::{
    collections::{BTreeMap, VecDeque},
    sync::Arc,
};
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub type Address = [u8; 20];
#[cfg(short_key)]
pub type Digest = [u8; 31];
#[cfg(not(short_key))]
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
pub type Bytes = Arc<Vec<u8>>;
#[repr(C)]
pub struct Row(pub Header, pub Vec<Bytes>);
pub fn append(rows: &mut Vec<Row>, row: Row) {
    rows.push(row)
}
pub fn release(v: Bytes) {
    drop(v)
}
#[cfg(not(short_key))]
const _: () = {
    assert!(size_of::<Header>() == 376);
    assert!(size_of::<Row>() == 400);
    assert!(size_of::<Bytes>() == 8);
};
