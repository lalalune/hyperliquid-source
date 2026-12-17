#![forbid(unsafe_code)]
// Message layouts adapted from RE-008-node115-consensus-identity-batch-15/source/messages.rs.
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
pub type Bytes = Arc<Vec<u8>>;
pub type Address = [u8; 20];
pub type Digest = [u8; 32];
/// Insertion-ordered ring for few entries, tree for many.
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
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
pub struct Body {
    pub header: Header,
    pub certified: Option<Certified>,
}
#[repr(C)]
pub struct Certified {
    pub header: Header,
    pub qc: Qc,
}
#[repr(C)]
pub struct Row {
    pub key: [u64; 4],
    pub data: Bytes,
}
pub struct Split(pub Arc<Body>, pub Arc<Vec<Row>>);
pub enum ClientError {
    PeerOnly,
    InvalidRange(u64, u64),
    RangeTooLarge,
    RateLimited,
    NoBlocks,
    TooSmall(u64, u64),
    TooLarge(u64, u64),
}
pub struct Status {
    pub round: Option<u64>,
    pub fields: [u64; 4],
}
pub enum Reply {
    ClientBlocks(Result<Vec<Split>, ClientError>),
    Peers(L1Map<std::net::Ipv4Addr, (u64, bool)>),
    Status(Option<Status>),
}
#[path = "../../../../../research/work-items/RE-012-node115-gossip-error-ownership/error.rs"]
pub mod error;
#[inline(never)]
pub fn drop_pair(a: Arc<Body>, b: Arc<Vec<Row>>) {
    drop((a, b))
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::{mem::size_of, net::Ipv4Addr};
    #[test]
    fn release_strides_and_status_niche() {
        assert_eq!(size_of::<Split>(), 16);
        assert_eq!(size_of::<(Ipv4Addr, (u64, bool))>(), 24);
        assert_eq!(size_of::<Reply>(), 48);
        assert_eq!(size_of::<Option<Status>>(), 48);
    }
}
