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
#[inline(never)]
pub fn release(a: Arc<Body>, b: Arc<Vec<Row>>, c: Bytes) {
    drop((a, b, c));
}
pub enum Rejected {
    Plain(Bytes),
    Split(Arc<Body>, Option<Arc<Vec<Row>>>),
}
#[inline(never)]
pub fn pin() -> *const () {
    std::ptr::drop_in_place::<Rejected> as *const ()
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};
    #[test]
    fn allocation_layouts() {
        assert_eq!(size_of::<Body>() + 16, 0x368);
        assert_eq!(size_of::<Row>(), 40);
        assert_eq!(offset_of!(Row, data), 32);
        assert_eq!(size_of::<Rejected>(), 16);
        assert_eq!(size_of::<Vec<Row>>() + 16, 40);
    }
}

#[inline(never)]
pub fn closed(_: Rejected) -> anyhow::Error {
    #[cfg(feature = "wrong-literal")]
    return anyhow::anyhow!("client block receiver CLOSED");
    #[cfg(not(feature = "wrong-literal"))]
    return anyhow::anyhow!("client block receiver closed");
}
