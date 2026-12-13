use ethers_core::{
    types::{H160, H256, U256},
    utils::keccak256,
};
use secp256k1::{
    ecdsa::{RecoverableSignature, RecoveryId},
    Error, Message, Secp256k1, VerifyOnly,
};
use std::sync::LazyLock;
static CONTEXT: LazyLock<Secp256k1<VerifyOnly>> = LazyLock::new(Secp256k1::verification_only);
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Signature {
    pub r: U256,
    pub s: U256,
    pub v: u8,
}

#[inline(never)]
pub fn curve(sig: &Signature, digest: [u8; 32]) -> anyhow::Result<H160> {
    let sig = *sig;
    let message = Message::from_digest(digest);
    let mut compact = [0u8; 64];
    sig.r.to_big_endian(&mut compact[..32]);
    sig.s.to_big_endian(&mut compact[32..]);
    let id = match sig.v {
        0 | 27 => 0,
        1 | 28 => 1,
        35..=255 => (!sig.v & 1) as i32,
        _ => return Err(Error::InvalidRecoveryId.into()),
    };
    let signature = RecoverableSignature::from_compact(&compact, RecoveryId::from_i32(id)?)?;
    let bytes = CONTEXT
        .recover_ecdsa(&message, &signature)?
        .serialize_uncompressed();
    Ok(H160::from(H256(keccak256(&bytes[1..]))))
}

// Boundary check for the other, payload-bearing case of the same Error type.
#[inline(never)]
pub fn into_error(error: Error) -> anyhow::Error {
    error.into()
}
