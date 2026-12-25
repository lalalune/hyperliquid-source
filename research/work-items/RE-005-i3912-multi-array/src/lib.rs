// SPDX-License-Identifier: MIT
// RE-005 #3912. Adapted from RE-001-node115-p06-multisig-hash-bytes (MIT).
mod galloc {
    #[global_allocator]
    static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
}

// The 418-variant, 112-byte Error layout of RE-005 / RE-001-i3925-vaults-error-drop, with one change: E417 carries a
// u128, so Error is 16-byte aligned. #115 copies the Err payload to the caller with movaps at out+0x20..0x60 (README).
include!("../../RE-001-node115-p06-multisig-hash-bytes/src/tags.rs");

use primitive_types::{H160, U256};
use serde::Serialize;

#[derive(Serialize, Clone, Copy)]
pub struct Address(pub H160);
#[derive(Serialize, Clone, Copy)]
pub struct User(pub Address);
#[derive(Serialize, Clone)]
pub struct Signature {
    pub r: U256,
    pub s: U256,
    pub v: u8,
}
#[derive(Serialize, Clone)]
pub struct UnvalidatedCollection<T>(pub T);

/// Stand-in for the inner Action; only its hash-bytes encoder (#115 0x36c5720) is called.
pub struct Action(pub [u64; 4]);

#[inline(never)]
pub fn n115_36c5720(a: &Action) -> Result<Vec<u8>, Error> {
    let a = std::hint::black_box(a);
    if a.0[0] == 0 {
        return Err(Error::E2);
    }
    Ok(vec![0u8; a.0[1] as usize])
}

#[repr(C)]
pub struct MultiSigPayload {
    pub action: Box<Action>,
    pub multi_sig_user: User,
    pub outer_signer: Address,
}

#[repr(C)]
pub struct MultiSigAction {
    pub signatures: UnvalidatedCollection<Vec<Signature>>,
    pub payload: MultiSigPayload,
    pub signature_chain_id: U256,
}

mod bytes_field {
    pub fn serialize<S: serde::Serializer>(v: &Vec<u8>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }
}

#[derive(Serialize)]
pub struct MultiSigVecData {
    pub signature_chain_id: U256,
    pub multi_sig_user: User,
    pub signatures: UnvalidatedCollection<Vec<Signature>>,
    pub outer_signer: H160,
    #[serde(with = "bytes_field")]
    pub inner_custom_vec: Vec<u8>,
}

impl From<rmp_serde::encode::Error> for Error {
    fn from(e: rmp_serde::encode::Error) -> Self {
        Error::E193(e)
    }
}

#[inline(never)]
pub fn multi_sig_hash_bytes(a: &MultiSigAction) -> Result<Vec<u8>, Error> {
    let multi_sig_user = a.payload.multi_sig_user;
    let outer_signer = a.payload.outer_signer.0;
    let inner_custom_vec = n115_36c5720(&a.payload.action)?;
    let signatures = a.signatures.clone();
    // Stage the payload first, then attach both signatory fields before serialization.
    let mut data = MultiSigVecData {
        inner_custom_vec,
        signature_chain_id: a.signature_chain_id,
        multi_sig_user,
        signatures: UnvalidatedCollection(Vec::new()),
        outer_signer: H160::zero(),
    };
    data.signatures = signatures;
    data.outer_signer = outer_signer;
    let mut out = vec![2u8];
    let bytes = rmp_serde::to_vec(&data)?;
    out.extend(bytes);
    Ok(out)
}

// Build device: in #115 rmp-serde serialize_bytes (0x4199e30) has other users and stays out of line;
// these two never-inlined users give it the same status here. They are not claimed to exist in the node.
#[derive(Serialize)]
pub struct BytesOne(#[serde(with = "bytes_field")] pub Vec<u8>, pub u64);
#[derive(Serialize)]
pub struct BytesTwo {
    pub a: u64,
    #[serde(with = "bytes_field")]
    pub b: Vec<u8>,
}

#[inline(never)]
pub fn bytes_company_one(v: &BytesOne) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec(v)
}

#[inline(never)]
pub fn bytes_company_two(v: &BytesTwo) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec(v)
}

#[no_mangle]
pub fn company() -> (
    fn(&BytesOne) -> Result<Vec<u8>, rmp_serde::encode::Error>,
    fn(&BytesTwo) -> Result<Vec<u8>, rmp_serde::encode::Error>,
) {
    (bytes_company_one, bytes_company_two)
}

#[no_mangle]
pub fn error_drop() -> unsafe fn(*mut Error) {
    std::ptr::drop_in_place
}

#[no_mangle]
pub fn keep() -> fn(&MultiSigAction) -> Result<Vec<u8>, Error> {
    multi_sig_hash_bytes
}

#[cfg(test)]
mod tests;
