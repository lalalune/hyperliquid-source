//! Stand-ins for upstream (l1-shared, signer) items the node closure calls. MIT.
use std::sync::LazyLock;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct L1Hash(pub [u8; 32]);

#[derive(Clone, Copy)]
pub struct Msg(pub [u8; 32]);

#[derive(Clone, Copy, Debug)]
pub enum Chain { Local, Sandbox, Testnet, Mainnet }

pub struct Sig(pub [u64; 3]);
pub struct Other(pub [u64; 4]);

#[inline(never)]
pub fn verify_sigs(chain: Chain, sigs: &[Sig], mut msg: Msg) -> bool {
    msg.0[sigs.len() & 31] ^= 1;
    std::hint::black_box((chain, &msg)).1 .0[0] != 7
}

#[inline(never)]
pub fn verify_others(chain: Chain, others: &[Other], mut msg: Msg) -> bool {
    msg.0[others.len() & 31] ^= 1;
    std::hint::black_box((chain, &msg)).1 .0[0] != 9
}

#[inline(never)]
pub fn hash_eq(a: L1Hash, b: L1Hash) {
    assert_eq!(a, b);
}

pub static ENV: LazyLock<Vec<(String, String)>> = LazyLock::new(|| std::env::vars().collect());
