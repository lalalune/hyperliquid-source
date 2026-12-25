// MIT. Node #115 0x434d2c0: install one system contract in the EVM state.
// Types are layout models. The state operations are other node functions and only have signatures here.
mod jem_shim;

use bytes::Bytes;
use code::{Bytecode, Hash32};
use std::hint::black_box;
use std::mem::offset_of;
use std::ptr::NonNull;

#[global_allocator]
static GLOBAL: jem_shim::Jemalloc = jem_shim::Jemalloc;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Address(pub [u8; 20]);
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Word(pub [u64; 4]);
const ZERO: Word = Word([0; 4]);
/// Keccak-256 of the empty string.
const KECCAK_EMPTY: Hash32 = Hash32([
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0, //
    0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
]);
/// Wrapped HYPE.
const WHYPE: Address = Address([0x55; 20]);

/// A short Solidity string: the text from the top byte down, twice its length in the lowest byte.
const fn short_string(text: &[u8]) -> Word {
    let mut limbs = [0u64; 4];
    limbs[0] = 2 * text.len() as u64;
    let mut i = 0;
    while i < text.len() {
        limbs[3 - i / 8] |= (text[i] as u64) << (56 - 8 * (i % 8));
        i += 1;
    }
    Word(limbs)
}
const NAME: Word = short_string(b"Wrapped HYPE");
const SYMBOL: Word = short_string(b"WHYPE");

/// An owned error behind one pointer whose first word leads to its drop function.
#[repr(C)]
pub struct ThinTable {
    pub drop: unsafe fn(NonNull<&'static ThinTable>),
}
pub struct Thin(NonNull<&'static ThinTable>);
impl Drop for Thin {
    #[inline]
    fn drop(&mut self) {
        unsafe { (self.0.as_ref().drop)(self.0) }
    }
}
/// Tags 0 and 1 own nothing, 2 owns a thin box, 3 and 4 own text.
pub enum Error {
    A,
    B,
    Boxed(Thin),
    Text(String),
    Decode(String),
}

#[derive(Clone, Copy)]
pub struct Account {
    balance: Word,
    nonce: u64,
    code_hash: Hash32,
}
impl Account {
    #[inline]
    fn is_empty(&self) -> bool {
        let empty = (self.nonce == 0) & (self.balance == ZERO);
        let code_hash = self.code_hash;
        empty && code_hash == KECCAK_EMPTY
    }
}
impl Default for Account {
    #[inline]
    fn default() -> Self {
        Self { balance: ZERO, nonce: 0, code_hash: KECCAK_EMPTY }
    }
}
const _: () = assert!(offset_of!(Account, code_hash) == 0x20 && offset_of!(Account, nonce) == 0x40);

pub struct Accounts([u64; 4]);
pub struct CodeHashes([u64; 4]);
pub struct Codes([u64; 4]);
pub struct Slots([u64; 4]);
#[derive(Clone, Copy)]
pub struct SlotKey { who: Address, index: Word }
#[repr(C)]
pub struct State {
    head: [u8; 0x20],
    accounts: Accounts,
    front: [u8; 0x908 - 0x40],
    code_hashes: CodeHashes,
    codes: Codes,
    middle: [u8; 0x1210 - 0x948],
    slots: Slots,
}

unsafe extern "Rust" {
    fn node_keccak(bytes: &Bytes) -> Hash32;
    fn node_get_account(table: &Accounts, who: Address) -> Result<Option<Account>, Error>;
    fn node_get_code(table: &Codes, hash: Hash32) -> Result<Option<Bytecode>, Error>;
    fn node_new_code(bytes: Bytes) -> Bytecode;
    fn node_replace_code(hashes: &mut CodeHashes, hash: &Hash32, code: &Bytecode);
    fn node_replace_account(state: &mut State, who: &Address, account: &Account);
    fn node_remove_account(state: &mut State, who: &Address) -> bool;
    fn node_remove_prefix(slots: &mut Slots, prefix: &[u8]) -> usize;
    fn node_remove_slot(slots: &mut Slots, key: &SlotKey) -> bool;
    fn node_replace_slot(slots: &mut Slots, key: &SlotKey, value: &Word);
}
/// 0x467ed80.
#[inline(never)]
fn keccak256(bytes: &Bytes) -> Hash32 {
    unsafe { node_keccak(bytes) }
}
/// 0x3d48970.
#[inline(never)]
fn get_account(table: &Accounts, who: Address) -> Result<Option<Account>, Error> {
    unsafe { node_get_account(table, who) }
}
/// 0x3d48830.
#[inline(never)]
fn get_code(table: &Codes, hash: Hash32) -> Result<Option<Bytecode>, Error> {
    unsafe { node_get_code(table, hash) }
}
/// 0x4325cd0.
#[inline(never)]
fn new_code(bytes: Bytes) -> Bytecode {
    unsafe { node_new_code(bytes) }
}
/// 0x3c28a90.
#[inline(never)]
fn replace_code(hashes: &mut CodeHashes, hash: &Hash32, code: &Bytecode) {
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
/// 0x3c27a20.
#[inline(never)]
fn remove_slot(slots: &mut Slots, key: &SlotKey) -> bool {
    unsafe { node_remove_slot(slots, key) }
}
/// 0x3c287d0.
#[inline(never)]
fn replace_slot(slots: &mut Slots, key: &SlotKey, value: &Word) {
    unsafe { node_replace_slot(slots, key, value) }
}

/// Not `#[inline]`: rustc compiles these apart from `install`, and ThinLTO inlines them there.
mod tables {
    use super::*;

    pub fn read_code(table: &Codes, hash: Hash32) -> Option<Bytecode> {
        get_code(table, hash).unwrap_or_else(|_| None)
    }
    pub fn read_account(table: &Accounts, who: Address) -> Option<Account> {
        get_account(table, who).unwrap_or_else(|_| None)
    }
    pub fn put_code(hashes: &mut CodeHashes, hash: &Hash32, code: &Bytecode) {
        replace_code(hashes, hash, &code.clone())
    }
    /// An empty account is removed with its slots.
    pub fn put_account(state: &mut State, who: &Address, account: &Account) {
        if account.is_empty() {
            remove_account(state, who);
            remove_prefix(&mut state.slots, &{ *who }.0);
        } else {
            replace_account(state, who, account);
        }
    }
    pub fn put_slot(slots: &mut Slots, key: SlotKey, value: Word) {
        if value == ZERO {
            remove_slot(slots, &key);
        } else {
            replace_slot(slots, &key, &value);
        }
    }
}
use tables::*;

#[inline(never)]
pub fn install(state: &mut State, who: &Address, bytes: &Bytes) {
    let hash = keccak256(bytes);
    let mut account = read_account(&state.accounts, *who).unwrap_or_default();
    if let Some(same) = read_code(&state.codes, hash).map(|present| present.original() == &bytes[..]) {
        if same & (account.code_hash == hash) {
            return;
        }
    }
    let code = new_code(bytes.clone());
    account.code_hash = code.hash();
    put_code(&mut state.code_hashes, &hash, &code);
    put_account(state, who, &account);
    if *who == WHYPE {
        for (index, value) in [(0u64, NAME), (1, SYMBOL), (2, Word([18, 0, 0, 0]))] {
            put_slot(&mut state.slots, SlotKey { who: *who, index: Word([index, 0, 0, 0]) }, value);
        }
    }
}

/// A second caller, so that the prefix length stays an argument.
#[inline(never)]
fn remove_other_prefix(slots: &mut Slots, prefix: &[u8]) -> usize {
    remove_prefix(slots, prefix)
}

fn main() {
    black_box(install as *const ());
    black_box(remove_other_prefix as *const ());
}
