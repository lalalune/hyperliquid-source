// MIT. Node #115 0x38c2a40: store one account, and its code, in the EVM state.
// Types are layout models. The state operations are other node functions and only have signatures here.
#[cfg(not(feature = "run"))]
mod jem_shim;
#[cfg(feature = "run")]
mod run;

use code::{Bytecode, Word};
use std::hint::black_box;

#[cfg(not(feature = "run"))]
#[global_allocator]
static GLOBAL: jem_shim::Jemalloc = jem_shim::Jemalloc;

pub type Address = [u8; 20];
const ZERO: Word = [0; 4];
/// Keccak-256 of the empty string.
const KECCAK_EMPTY: Word = [0x3c23f7860146d2c5, 0xc003c7dcb27d7e92, 0x3b2782ca53b600e5, 0x70a4855d04d8fa7b];

pub struct Error {
    pub message: String,
}
pub struct Slice(pub *mut u8);
impl Drop for Slice {
    fn drop(&mut self) {
        code::destroy_slice(self.0)
    }
}

pub struct Db([u64; 4]);
#[repr(C)]
pub struct Store {
    head: [u64; 8],
    db: &'static Db,
}
impl Store {
    #[inline]
    fn get(&self, key: Vec<u8>) -> Result<Option<Slice>, Error> {
        get_pinned(self.db, key)
    }
}

/// Code by hash in the database.
#[repr(C)]
pub struct CodeTable {
    prefix: [u64; 3],
    store: &'static Store,
}
impl CodeTable {
    #[inline]
    fn get(&self, hash: Word) -> Result<Option<Slice>, Error> {
        self.store.get(code_key(self, hash))
    }
    /// A failed read counts as a missing row.
    #[inline]
    fn contains(&self, hash: Word) -> bool {
        matches!(self.get(hash), Ok(Some(_)))
    }
}
pub struct CodeHashes([u64; 4]);
pub struct Slots([u64; 4]);
#[repr(C)]
pub struct State {
    head: [u8; 0x908],
    code_hashes: CodeHashes,
    codes: CodeTable,
    middle: [u8; 0x1210 - 0x948],
    slots: Slots,
}

#[repr(C)]
pub struct AccountInfo {
    balance: Word,
    code_hash: Word,
    nonce: u64,
    code: Option<Bytecode>,
}
#[repr(C)]
pub struct Account {
    balance: Word,
    code_hash: Word,
    nonce: u64,
}

extern "Rust" {
    fn node_code_key(table: &CodeTable, hash: Word) -> Vec<u8>;
    fn node_get_pinned(db: &Db, key: Vec<u8>) -> Result<Option<Slice>, Error>;
    fn node_replace_code(hashes: &mut CodeHashes, hash: &Word, code: &Bytecode);
    fn node_replace_account(state: &mut State, who: &Address, account: &Account);
    fn node_remove_account(state: &mut State, who: &Address) -> bool;
    fn node_remove_prefix(slots: &mut Slots, prefix: &[u8]) -> usize;
}
/// 0x3d48680.
#[inline(never)]
fn code_key(table: &CodeTable, hash: Word) -> Vec<u8> {
    unsafe { node_code_key(table, hash) }
}
/// 0x3d5e960.
#[inline(never)]
fn get_pinned(db: &Db, key: Vec<u8>) -> Result<Option<Slice>, Error> {
    unsafe { node_get_pinned(db, key) }
}
/// 0x3c28a90.
#[inline(never)]
fn replace_code(hashes: &mut CodeHashes, hash: &Word, code: &Bytecode) {
    unsafe { node_replace_code(hashes, hash, code) }
}
/// 0x3c28d80.
#[inline(never)]
fn replace_account(state: &mut State, who: &Address, account: &Account) {
    unsafe { node_replace_account(state, who, account) }
}
/// 0x3c27ba0.
#[inline(never)]
fn remove_account(state: &mut State, who: &Address) -> bool {
    unsafe { node_remove_account(state, who) }
}
/// 0x3c27d10.
#[inline(never)]
fn remove_prefix(slots: &mut Slots, prefix: &[u8]) -> usize {
    unsafe { node_remove_prefix(slots, prefix) }
}

/// Drop empty code and make the code hash agree with the code.
#[inline]
fn normalize(info: AccountInfo) -> (Account, Option<Bytecode>) {
    let AccountInfo { nonce, code_hash, code, balance } = info;
    let code = code.filter(|code| !code.is_empty());
    let code_hash = match &code {
        Some(code) if code_hash == KECCAK_EMPTY || code_hash == ZERO => code.hash(),
        _ if code_hash == ZERO => KECCAK_EMPTY,
        _ => code_hash,
    };
    (Account { balance, code_hash, nonce }, code)
}

#[inline]
fn put_code(hashes: &mut CodeHashes, hash: &Word, code: &Bytecode) {
    replace_code(hashes, hash, &code.clone())
}

/// An account without balance, nonce and code is removed with its slots.
#[inline(never)]
pub fn put_account(state: &mut State, who: &Address, info: AccountInfo) -> Account {
    let (account, code) = normalize(info);
    let hash = &account.code_hash;
    if let Some(code) = code {
        if !state.codes.contains(*hash) {
            put_code(&mut state.code_hashes, hash, &code);
        }
    }
    // The copy of the hash ends with the condition, so its stack slot is shared.
    if {
        let code_hash = account.code_hash;
        (account.balance == ZERO) & (account.nonce == 0) && code_hash == KECCAK_EMPTY
    } {
        remove_account(state, who);
        remove_prefix(&mut state.slots, &{ *who });
    } else {
        replace_account(state, who, &account);
    }
    account
}

/// A second caller, so that the prefix length stays an argument.
#[inline(never)]
fn remove_other_prefix(slots: &mut Slots, prefix: &[u8]) -> usize {
    remove_prefix(slots, prefix)
}

fn main() {
    black_box(put_account as *const ());
    black_box(remove_other_prefix as *const ());
    #[cfg(feature = "run")]
    run::check();
}
