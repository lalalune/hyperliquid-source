//! Stand-ins for the EVM state types and for the account writer, which #115 keeps in other crates than the
//! commit. Offsets and drop order follow the target; names follow revm-state where the fields agree.
use std::collections::HashMap;
use std::hash::{BuildHasher, DefaultHasher};
use std::num::NonZeroU32;
use std::sync::Arc;

pub type U256 = [u64; 4];
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct B256(pub [u8; 32]);
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Address(pub [u8; 20]);

/// Shared bytecode. The boxed field only gives it a drop that can unwind.
pub struct Code {
    pub bytes: Box<dyn Send + Sync>,
    pub head: [u64; 6],
}
pub struct Bytecode(pub Arc<Code>);

pub struct AccountInfo {
    pub balance: U256,
    pub nonce: u64,
    pub code_hash: B256,
    pub account_id: Option<NonZeroU32>,
    pub code: Option<Bytecode>,
}

/// One word, as in the tables of #115. Iteration never hashes.
#[derive(Clone, Default)]
pub struct Seed(u64);
impl BuildHasher for Seed {
    type Hasher = DefaultHasher;
    fn build_hasher(&self) -> DefaultHasher {
        DefaultHasher::new()
    }
}

#[derive(Clone, Copy)]
pub struct Slot {
    pub original: U256,
    pub present: U256,
    pub transaction_id: u32,
    pub is_cold: bool,
}
impl Slot {
    pub fn is_changed(&self) -> bool {
        self.original != self.present
    }
}

pub struct Account {
    pub info: AccountInfo,
    pub storage: HashMap<U256, Slot, Seed>,
    pub original_info: Option<Box<AccountInfo>>,
    pub transaction_id: u32,
    pub status: u8,
}
impl Account {
    #[inline]
    pub fn is_touched(&self) -> bool {
        self.status & 4 == 4
    }
    #[inline]
    pub fn is_selfdestructed(&self) -> bool {
        self.status & 2 == 2
    }
}
pub type State = HashMap<Address, Account, Seed>;

/// The normalised account that 0x38c2a40 returns.
#[derive(Clone, Copy)]
pub struct Record {
    pub balance: U256,
    pub code_hash: B256,
    pub nonce: u64,
}
/// Signature of 0x38c2a40; its body is in RE-011-node115-evm-account-put.
#[inline(never)]
pub fn put_account(db: *mut (), who: &Address, info: AccountInfo) -> Record {
    let AccountInfo { balance, nonce, code_hash, code, .. } = info;
    std::hint::black_box((db, who));
    drop(std::hint::black_box(code));
    Record { balance, code_hash, nonce }
}
/// Keeps the out-of-line `Arc::drop_slow` in this crate; #115 reaches it through a GOT slot.
pub fn release(code: Bytecode) {
    drop(code)
}

fn width(n: usize) -> usize {
    if n == 0 {
        panic!("empty")
    }
    n.count_ones() as usize
}
/// Build device, not recovered code: folds to nothing at link time, but may unwind before that.
pub fn check_width(n: usize) -> usize {
    let w = width(n);
    if w != 1 {
        panic!("not a power of two")
    }
    w
}
