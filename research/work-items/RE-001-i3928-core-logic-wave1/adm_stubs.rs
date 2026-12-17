#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::hint::black_box;
use std::sync::LazyLock;

#[derive(Clone, Copy)]
pub enum SignerClass {
    Validator(bool),
    ResolveSigner,
    AnyUser,
    Disallowed,
}

#[repr(C)]
pub struct Allowlist {
    pub root: usize,
    pub height: usize,
    pub pad: [u64; 3],
}

pub static ALLOWLIST_MAINNET: LazyLock<Allowlist> = LazyLock::new(|| Allowlist {
    root: 0,
    height: 0,
    pad: [0; 3],
});
pub static ALLOWLIST_OTHER: LazyLock<Allowlist> = LazyLock::new(|| Allowlist {
    root: 0,
    height: 0,
    pad: [0; 3],
});

#[inline(never)]
pub fn action_signer_class(action: &u64) -> SignerClass {
    black_box(action);
    black_box(SignerClass::AnyUser)
}

#[inline(never)]
pub fn is_valid_signer(c_staking: &[u64; 4], user: &[u8; 20]) -> bool {
    black_box((c_staking, user));
    black_box(false)
}
