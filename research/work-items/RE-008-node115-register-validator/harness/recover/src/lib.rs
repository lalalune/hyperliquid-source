//! Boundary of the compact signature recovery (node 0x1536a90): only its signature matters here.
use ethers_core::types::{H160, U256};

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Signature {
    pub r: U256,
    pub s: U256,
    pub v: u64,
}

/// Stand-in body: the caller sees an opaque call that returns an address or a boxed error.
#[inline(never)]
pub fn curve(signature: &Signature, digest: [u8; 32]) -> anyhow::Result<H160> {
    let v = std::hint::black_box(signature.v);
    if v > 1 {
        return Err(anyhow::anyhow!("recovery id {v}"));
    }
    Ok(H160::from_slice(&std::hint::black_box(digest)[12..]))
}
