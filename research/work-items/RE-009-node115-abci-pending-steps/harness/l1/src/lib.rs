//! Types of the state crate: validator registry, its error and the quorum of a state hash.
use base::l1_map::L1Map;
use std::hint::black_box;

pub type Key = [u8; 32];
pub type Address = [u8; 20];
pub type Vote = [u64; 9];

/// Error with 0x1a2 kinds; some of them own memory.
#[repr(u16)]
pub enum L1Error {
    Text(String) = 0,
    Names(String, String) = 3,
    Rows(Vec<String>) = 5,
    Asset(u64, String) = 9,
    Coins(u32, Vec<(String, u64)>) = 14,
    Nested(Box<L1Error>) = 21,
    Range(u64, u64, String) = 33,
    Three(String, String, String) = 40,
    Words(Vec<Vec<u64>>) = 47,
    Late([u64; 4], String, Vec<String>) = 61,
    Maybe(Option<String>, Option<String>) = 77,
    MissingKey = 152,
    MissingEpoch = 155,
    Pair([u64; 12], String) = 0x1a1,
}
const _: () = {
    assert!(size_of::<L1Error>() == 0x80);
};

/// Validator snapshots. The word at +0x58 is the current epoch.
#[repr(C)]
pub struct Registry {
    before: [u64; 11],
    pub epoch: u64,
}

impl Registry {
    /// 0x36ca940
    #[inline(never)]
    pub fn address(&self, key: Key, epoch: u64) -> Result<Address, L1Error> {
        black_box((&self.before, &key, epoch));
        black_box(Err(L1Error::MissingKey))
    }
}

/// Signers of one state hash with a quorum. K is the signing key or the address of a validator.
pub struct Quorum<K, H> {
    pub hash: H,
    pub signers: L1Map<K, Vote>,
    pub weights: L1Map<Address, Vote>,
}

/// Two kinds of state hashes.
pub struct Digest<const N: usize>(pub [u8; 32]);

pub type Ready<H> = (u64, Quorum<Address, H>);

/// A user in this crate, so that `RawVec::grow_one` is instantiated here and called through the GOT.
#[inline(never)]
pub fn push<H>(rows: &mut Vec<Ready<H>>, row: Ready<H>) {
    rows.push(row);
}
#[inline(never)]
pub fn keep() {
    black_box(push::<Digest<1>> as fn(_, _));
    black_box(push::<Digest<2>> as fn(_, _));
    black_box(push::<Digest<3>> as fn(_, _));
}
