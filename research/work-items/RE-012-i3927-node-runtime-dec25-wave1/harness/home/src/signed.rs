//! Signed uploads with an index. The types follow wave 34, which matched `download`.
use base::lock::Store;
use serde_json::Value;

/// A compact signature: two 256-bit words and the recovery value.
pub struct Signature {
    pub r: [u64; 4],
    pub s: [u64; 4],
    pub v: u64,
}
pub struct SignedIndexedUpload {
    pub hvs: Value,
    pub a: Vec<Signature>,
    pub b: Vec<Signature>,
}

pub type Address = [u8; 20];

/// Weighted signers. Field names are ours.
#[derive(Default)]
pub struct Signers {
    pub first: Option<u64>,
    pub weights: Store<Address, Address>,
    pub fraction: f64,
}

/// The checked content of an upload.
#[derive(Default)]
pub struct Artifact {
    pub index: u64,
    pub signers: Signers,
}

base::filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);
