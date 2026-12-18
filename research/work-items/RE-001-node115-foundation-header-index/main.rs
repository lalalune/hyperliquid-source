// Layout from RE-008-node115-consensus-identity-batch-17, using the base L1Map.
use node115_base::l1_map::L1Map;
use std::{hint::black_box, ptr::drop_in_place};
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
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
pub struct Index {
    pub keys: Vec<Digest>,
    pub n: u64,
    pub map: L1Map<Digest, Header>,
    pub extra: [u64; 2],
}
const _: () = {
    assert!(size_of::<Header>() == 376);
    assert!(size_of::<Index>() == 80);
    assert!(std::mem::offset_of!(Index, map) == 32);
    assert!(std::mem::offset_of!(Header, parent) == 24);
    assert!(size_of::<(Digest, Header)>() == 408);
};
fn main() {
    #[cfg(iter)]
    black_box(drop_in_place::<std::collections::btree_map::IntoIter<Digest, Header>> as *const ());
    black_box(drop_in_place::<Index> as *const ());
}
