#![forbid(unsafe_code)]
#![allow(dead_code)]

use adm_stubs::{
    action_signer_class, is_valid_signer, Allowlist, SignerClass, ALLOWLIST_MAINNET,
    ALLOWLIST_OTHER,
};
use std::hint::black_box;
use std::sync::LazyLock;

#[repr(u16)]
pub enum StakingErr {
    Placeholder0 = 0,
    UnauthorizedSigner = 0x7f,
    DisallowedAction = 0x81,
    Align16(u128) = 0x1a0,
    WidePayload([u16; 55]) = 0x1a1,
}

#[repr(C)]
pub struct ExchangeStub {
    pub pad0: [u8; 0xb9a],
    pub chain: u8,
    pub pad1: [u8; 0x3f08 - 0xb9b],
    pub c_staking: [u64; 4],
}

#[repr(u8)]
pub enum SearchRes {
    Found([u64; 3]) = 0,
    GoDown([u64; 3]) = 1,
}

#[inline(never)]
pub fn search_tree(root: usize, height: usize, key: &[u8; 20]) -> SearchRes {
    black_box((root, height, key));
    black_box(SearchRes::GoDown([0; 3]))
}

#[inline(never)]
pub fn resolve_signer(ex: &ExchangeStub, user: &[u8; 20]) -> Result<[u8; 20], StakingErr> {
    black_box((ex, user));
    black_box(Ok([0; 20]))
}

#[inline(never)]
pub fn admission_signer_check(
    action: &u64,
    user: &[u8; 20],
    ex: &ExchangeStub,
) -> Result<[u8; 20], StakingErr> {
    let mut out = *user;
    match action_signer_class(action) {
        SignerClass::Validator(allow_list) => {
            if !is_valid_signer(&ex.c_staking, user) {
                if !allow_list {
                    return Err(StakingErr::UnauthorizedSigner);
                }
                let lazy: &LazyLock<Allowlist> = if ex.chain == 3 {
                    &ALLOWLIST_MAINNET
                } else {
                    &ALLOWLIST_OTHER
                };
                let set = &**lazy;
                let key = *user;
                if set.root == 0 {
                    return Err(StakingErr::UnauthorizedSigner);
                }
                if !matches!(search_tree(set.root, set.height, &key), SearchRes::Found(_)) {
                    return Err(StakingErr::UnauthorizedSigner);
                }
            }
        }
        SignerClass::ResolveSigner => {
            out = resolve_signer(ex, user)?;
        }
        SignerClass::AnyUser => {}
        SignerClass::Disallowed => {
            return Err(StakingErr::DisallowedAction);
        }
    }
    Ok(out)
}
