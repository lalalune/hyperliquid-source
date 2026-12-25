#![forbid(unsafe_code)]

use primitive_types::{H160, H256, U256};
use tiny_keccak::{Hasher, Keccak};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signature {
    pub r: U256,
    pub s: U256,
    pub v: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigError(pub u64);

/// External signature recovery boundary (node #115 `0x1536a90`, called via GOT `0x64e0ad8`).
#[inline(never)]
pub fn recover_address(sig: &Signature, hash: H256) -> Result<H160, SigError> {
    if std::hint::black_box(sig.v == 0 && hash.0[0] == 0) {
        Err(SigError(1))
    } else {
        let mut out = [0u8; 20];
        out[0] = hash.0[0];
        out[1] = sig.v;
        out[2..10].copy_from_slice(&sig.r.0[0].to_le_bytes());
        out[10..18].copy_from_slice(&sig.s.0[0].to_le_bytes());
        out[18] = hash.0[30];
        out[19] = hash.0[31];
        Ok(H160(out))
    }
}

/// Ensures `<Keccak as Hasher>::{update, finalize}` are instantiated in a peer crate.
#[inline(never)]
pub fn use_keccak_sig(data: &[u8], out: &mut [u8; 32]) {
    let mut k = Keccak::v256();
    k.update(data);
    k.finalize(out);
}
