//! #115 0x46dba10 (399 B): the createVault address entry (l1/vault). Independently authored, MIT.
//!
//! Observed in #115 (see README): clones `name` and `description`, stores the fee option as None
//! (tag 0, payload copied from the request), hashes `(creator, request)` through the out-of-line
//! 0x38d2ef0, returns the first 20 digest bytes as `Ok` (L1 error niche tag 0x1a2).
//!
//! Inferred, not observed: `description` is a one-field wrapper around `String` (`Text` here; the
//! #115 name is unknown). A plain `String` description gives the same length but stores the
//! description after the name; the extra Clone layer is the only form tried that reproduces the
//! #115 store order.
mod err;
pub use err::L1Err;
use std::hint::black_box;

#[derive(Clone, Copy)]
pub struct H160(pub [u8; 20]);

#[derive(Clone)]
pub struct Text(pub String);

/// Declaration order = the msgpack key order of the #115 request map serializer 0x46c9450.
#[derive(Clone)]
pub struct CreateVault {
    pub name: String,
    pub description: Text,
    pub initial_usd: u64,
    pub nonce: u64,
    pub max_usdc_fee: Option<u64>,
}

/// Stand-in for 0x38d2ef0 (rmp-serialize then Keccak-256): an opaque callee that may unwind.
#[inline(never)]
fn hash<T>(x: &T) -> [u8; 32] {
    if black_box(false) {
        panic!()
    }
    black_box(x);
    black_box([7u8; 32])
}

pub fn vault_address(creator: H160, req: &CreateVault) -> Result<H160, L1Err> {
    let mut req = req.clone();
    req.max_usdc_fee = None;
    let h = hash(&(creator, req));
    let mut a = [0u8; 20];
    a.copy_from_slice(&h[..20]);
    Ok(H160(a))
}
