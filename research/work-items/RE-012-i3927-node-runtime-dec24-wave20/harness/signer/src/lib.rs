//! Stand-ins for the two list checks, which #115 reaches through GOT slots, so they live in another crate.
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct L1Hash(pub [u8; 32]);
#[derive(Clone, Copy)]
pub struct Digest(pub [u8; 32]);
#[derive(Clone, Copy, Debug)]
pub enum Chain {
    Local,
    Sandbox,
    Testnet,
    Mainnet,
}
pub struct Left([u64; 3]);
pub struct Right([u64; 4]);

#[inline(never)]
pub fn check_left(chain: Chain, list: &[Left], mut digest: Digest) -> bool {
    digest.0[list.len() & 31] ^= 1;
    black_box((chain, &digest)).1.0[0] != 7
}
#[inline(never)]
pub fn check_right(chain: Chain, list: &[Right], mut digest: Digest) -> bool {
    digest.0[list.len() & 31] ^= 1;
    black_box((chain, &digest)).1.0[0] != 9
}
/// Another user of the comparison, so that its panic path belongs to this crate.
#[inline(never)]
pub fn same_hash(a: L1Hash, b: L1Hash) {
    assert_eq!(a, b);
}
