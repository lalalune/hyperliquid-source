//! Stand-in for the crate that owns the account writer called through the GOT by 0x38c3240.
use revm_context::primitives::{B256, U256, Address};
use revm_context::state::AccountInfo;

pub struct Record {
    pub balance: U256,
    pub code_hash: B256,
    pub nonce: u64,
}

#[inline(never)]
pub fn put_account(db: *mut (), a: &Address, info: AccountInfo) -> Record {
    let AccountInfo { balance, nonce, code_hash, code, .. } = info;
    std::hint::black_box((db, a));
    drop(std::hint::black_box(code));
    Record { balance, code_hash, nonce }
}
