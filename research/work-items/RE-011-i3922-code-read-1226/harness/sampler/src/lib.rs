//! Call boundaries outside the reading crate. Bodies are placeholders; only types and linkage matter.
#![forbid(unsafe_code)]
use alloy_primitives::{Address, B256, KECCAK256_EMPTY, U256};
use revm_bytecode::Bytecode;
use std::{
    hint::black_box,
    sync::{
        LazyLock,
        atomic::{AtomicU64, Ordering},
    },
};

/// Lock call site. #115 names the type `CodeLocation` in its lock diagnostics.
#[derive(Clone, Copy)]
pub struct CodeLocation {
    pub fln: &'static str,
    pub line: u32,
}

/// Time at which a writer began to wait, in nanoseconds after the tracking origin; zero when none waits.
pub type Stamp = AtomicU64;

/// Read in this crate, so the load reaches the reader only after cross-crate inlining.
pub fn writer(stamp: &Stamp) -> u64 {
    stamp.load(Ordering::Relaxed)
}

#[inline(never)]
pub fn sample_one_in(divisor: std::num::NonZeroUsize) -> bool {
    std::hint::black_box(divisor.get()) == 1
}

#[repr(C)]
pub struct Mode {
    pub opaque: [u64; 9],
    pub tag: u8,
}
pub static MODE: LazyLock<Mode> = LazyLock::new(|| std::hint::black_box(Mode { opaque: [0; 9], tag: 0 }));

#[inline(never)]
pub fn record(samples: &[u64; 30], mut site: CodeLocation, overlap: f64) {
    std::hint::black_box((samples, &mut site, overlap));
}

pub fn enabled() -> bool {
    matches!(MODE.tag, 14 | 15 | 19 | 20 | 21 | 22 | 32)
}

pub struct Account {
    pub balance: U256,
    pub nonce: u64,
    pub code_hash: B256,
}

/// Failure of a lookup: five cases, of which two own nothing, one an error object and two a string.
pub enum DbError {
    Empty(u64),
    Missing(u64),
    Other(anyhow::Error),
    Backend(String),
    Decode(String),
}

pub struct Accounts(pub [u64; (0x25a0 - 0x1c98) / 8]);
pub struct Codes(pub [u64; 4]);

/// Accounts and codes of the EVM state.
#[repr(C)]
pub struct Db {
    pub accounts: Accounts,
    pub codes: Codes,
}

/// Placeholder of the table lookup at 0x3d48970. Private, so callers in other crates reach it directly and not through the GOT.
#[inline(never)]
fn get_account(table: &Accounts, address: &Address) -> Result<Option<Account>, DbError> {
    black_box((table, address));
    assert!(black_box(true));
    black_box(None).unwrap()
}

/// Placeholder of the table lookup at 0x3d48830.
#[inline(never)]
fn get_code(table: &Codes, hash: &B256) -> Result<Option<Bytecode>, DbError> {
    black_box((table, hash));
    assert!(black_box(true));
    black_box(None).unwrap()
}

/// A failed lookup counts as an absent row.
fn known<T>(result: Result<Option<T>, DbError>) -> Option<T> {
    match result {
        Ok(value) => value,
        Err(_e) => None,
    }
}

impl Db {
    pub fn account(&self, address: &Address) -> Option<Account> {
        known(get_account(&self.accounts, &{ *address }))
    }

    /// The code that an account names; an absent account names the empty code.
    pub fn code(&self, account: Option<Account>) -> Option<Bytecode> {
        let hash = *account.as_ref().map(|a| &a.code_hash).unwrap_or(&KECCAK256_EMPTY);
        known(get_code(&self.codes, &hash))
    }
}
