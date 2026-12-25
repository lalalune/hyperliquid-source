//! `revm`-shaped database interface (`revm::Database` / `DatabaseCommit`) over the node #115
//! three-keyspace `EvmDb` state (`Ea` accounts `0x1a`, `Ec` contracts `0x1b`, `Es` storage
//! `0x1c`; `0x38c2690`), implemented for [`EvmStateAdapter`].
//!
//! Node #115 links `revm` (see `RE-002-i3929-revm-*` census) and drives it through an
//! `EvmDb`-backed database. The vendored `revm-*` trees in this repository are limited to
//! `revm-primitives` and `revm-bytecode`, so the database/commit boundary is re-authored here
//! as a dependency-free pair of traits with the same method shape:
//!
//! | revm trait method                 | here                         |
//! |-----------------------------------|------------------------------|
//! | `Database::basic`                 | [`EvmDatabase::basic`]       |
//! | `Database::code_by_hash`          | [`EvmDatabase::code_by_hash`]|
//! | `Database::storage`               | [`EvmDatabase::storage`]     |
//! | `Database::block_hash`            | [`EvmDatabase::block_hash`]  |
//! | `DatabaseCommit::commit`          | [`EvmDatabaseCommit::commit`]|
//!
//! Commits update logical records and their checkpoint accumulators in memory.
//! The persisted table wire encoding is outside this adapter.

use crate::fork_state::{EvmAccountRecord, EvmStateAdapter};
use crate::u256::U256;
use crate::{keccak256, Address, B256};

/// `keccak256("")`, the code hash of an account without code.
pub const KECCAK_EMPTY: B256 = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
    0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];

/// Blocks of history exposed to `BLOCKHASH`.
pub const BLOCK_HASH_WINDOW: u64 = 256;

/// What #115 answers for the hash of a block it did not keep: the Keccak-256 of the block number
/// in decimal (`0x43c8b20`, from `0x43c8bf8`).
pub fn missing_block_hash(number: u64) -> B256 {
    keccak256(number.to_string().as_bytes())
}

/// Account view returned by [`EvmDatabase::basic`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountInfo {
    pub balance: U256,
    pub nonce: u64,
    /// [`KECCAK_EMPTY`] when the account has no code.
    pub code_hash: B256,
}

impl AccountInfo {
    pub fn empty() -> Self {
        Self { balance: U256::ZERO, nonce: 0, code_hash: KECCAK_EMPTY }
    }

    /// EIP-161 emptiness: zero nonce, zero balance, no code.
    pub fn is_empty(&self) -> bool {
        self.nonce == 0 && self.balance.is_zero() && self.code_hash == KECCAK_EMPTY
    }
}

/// Read side (mirrors `revm::Database`, with `&self` receivers).
pub trait EvmDatabase {
    /// `None` when the account does not exist.
    fn basic(&self, address: &Address) -> Option<AccountInfo>;
    /// Runtime bytecode for `code_hash` (empty when unknown or [`KECCAK_EMPTY`]).
    fn code_by_hash(&self, code_hash: &B256) -> Vec<u8>;
    fn storage(&self, address: &Address, slot: &U256) -> U256;
    /// Hash of a historical block; [`missing_block_hash`] when it was not kept.
    fn block_hash(&self, number: u64) -> B256;
}

/// One account's net effect of a transaction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountChange {
    pub address: Address,
    /// `None` and a normalized empty result both erase the account and its storage.
    pub info: Option<AccountInfo>,
    /// Drop every existing storage slot before applying `storage` (account re-created or destroyed).
    pub clear_storage: bool,
    /// Final values; zero deletes the slot.
    pub storage: Vec<(U256, U256)>,
    /// A nonempty deployment uses the supplied hash, deriving it from the code
    /// only when the hash is zero or `KECCAK_EMPTY`.
    pub new_code: Option<Vec<u8>>,
}

/// Net state transition of one transaction, in ascending address order.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct StateChanges {
    pub accounts: Vec<AccountChange>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommitError {
    /// The backing record stores balances as `u128`; larger balances cannot be persisted.
    BalanceOverflow(Address),
}

/// Write side (mirrors `revm::DatabaseCommit`).
pub trait EvmDatabaseCommit {
    fn commit(&mut self, changes: StateChanges) -> Result<(), CommitError>;
}

impl EvmDatabase for EvmStateAdapter {
    fn basic(&self, address: &Address) -> Option<AccountInfo> {
        let rec = self.account(address)?;
        let code_hash = if rec.code_hash == [0u8; 32] { KECCAK_EMPTY } else { rec.code_hash };
        Some(AccountInfo { balance: U256::from_u128(rec.balance), nonce: rec.nonce, code_hash })
    }

    fn code_by_hash(&self, code_hash: &B256) -> Vec<u8> {
        if *code_hash == KECCAK_EMPTY || *code_hash == [0u8; 32] {
            return Vec::new();
        }
        self.code_by_hash(code_hash).map(<[u8]>::to_vec).unwrap_or_default()
    }

    fn storage(&self, address: &Address, slot: &U256) -> U256 {
        U256::from_be_bytes(self.storage_peek(address, &slot.to_be_bytes()))
    }

    fn block_hash(&self, number: u64) -> B256 {
        self.recorded_block_hash(number).unwrap_or_else(|| missing_block_hash(number))
    }
}

impl EvmDatabaseCommit for EvmStateAdapter {
    fn commit(&mut self, changes: StateChanges) -> Result<(), CommitError> {
        // Validate everything first so a failed commit leaves the state untouched.
        for change in &changes.accounts {
            if let Some(info) = &change.info {
                if info.balance.to_u128().is_none() {
                    return Err(CommitError::BalanceOverflow(change.address));
                }
            }
        }
        for change in changes.accounts {
            let Some(mut info) = change.info else {
                // 0x38c2a40 and 0x38c3240 both delete everything under the address.
                self.remove_account_and_storage(&change.address);
                continue;
            };
            // 0x38c2a87..0x38c2b5c. Empty code is dropped. A supplied nonempty
            // key bypasses the lazy hash computation, even for an occupied row.
            if info.code_hash == [0; 32] {
                info.code_hash = KECCAK_EMPTY;
            }
            if let Some(code) = change.new_code.filter(|code| !code.is_empty()) {
                if info.code_hash == KECCAK_EMPTY {
                    info.code_hash = keccak256(&code);
                }
                self.insert_code(info.code_hash, code);
            }
            // 0x38c2cf0 erases the account and its 20-byte prefix. The caller
            // branches past slot writes at 0x38c3497 on this same result.
            if info.is_empty() {
                self.remove_account_and_storage(&change.address);
                continue;
            }
            if change.clear_storage {
                self.clear_account_storage(&change.address);
            }
            let code_hash = if info.code_hash == KECCAK_EMPTY { [0; 32] } else { info.code_hash };
            self.set_account(
                change.address,
                EvmAccountRecord {
                    nonce: info.nonce,
                    balance: info.balance.to_u128().unwrap_or(0),
                    code_hash,
                },
            );
            for (slot, value) in change.storage {
                self.sstore(change.address, slot.to_be_bytes(), value.to_be_bytes());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keccak_empty_matches_hash_of_empty_input() {
        assert_eq!(keccak256(b""), KECCAK_EMPTY);
    }

    #[test]
    fn adapter_roundtrips_through_commit() {
        let mut st = EvmStateAdapter::new();
        let a = [1u8; 20];
        let code = vec![0x60, 0x00, 0x00];
        let ch = keccak256(&code);
        st.commit(StateChanges {
            accounts: vec![AccountChange {
                address: a,
                info: Some(AccountInfo { balance: U256::from_u64(5), nonce: 2, code_hash: ch }),
                clear_storage: false,
                storage: vec![(U256::from_u64(7), U256::from_u64(9))],
                new_code: Some(code.clone()),
            }],
        })
        .unwrap();
        let info = EvmDatabase::basic(&st, &a).unwrap();
        assert_eq!(info.nonce, 2);
        assert_eq!(info.balance, U256::from_u64(5));
        assert_eq!(EvmDatabase::code_by_hash(&st, &ch), code);
        assert_eq!(EvmDatabase::storage(&st, &a, &U256::from_u64(7)), U256::from_u64(9));
        assert_eq!(EvmDatabase::storage(&st, &a, &U256::from_u64(8)), U256::ZERO);
        assert!(EvmDatabase::basic(&st, &[2u8; 20]).is_none());

        // A nonempty replacement clears old storage before a later deletion.
        st.commit(StateChanges {
            accounts: vec![AccountChange {
                address: a,
                info: Some(AccountInfo { nonce: 1, ..AccountInfo::empty() }),
                clear_storage: true,
                storage: vec![],
                new_code: None,
            }],
        })
        .unwrap();
        assert_eq!(EvmDatabase::storage(&st, &a, &U256::from_u64(7)), U256::ZERO);
        assert_eq!(EvmDatabase::basic(&st, &a).unwrap().nonce, 1);
        st.commit(StateChanges {
            accounts: vec![AccountChange {
                address: a,
                info: None,
                clear_storage: true,
                storage: vec![],
                new_code: None,
            }],
        })
        .unwrap();
        assert!(EvmDatabase::basic(&st, &a).is_none());
    }

    #[test]
    fn oversized_balance_is_rejected_atomically() {
        let mut st = EvmStateAdapter::new();
        let r = st.commit(StateChanges {
            accounts: vec![
                AccountChange {
                    address: [1; 20],
                    info: Some(AccountInfo { balance: U256::ONE, nonce: 1, code_hash: KECCAK_EMPTY }),
                    clear_storage: false,
                    storage: vec![],
                    new_code: None,
                },
                AccountChange {
                    address: [2; 20],
                    info: Some(AccountInfo { balance: U256::MAX, nonce: 0, code_hash: KECCAK_EMPTY }),
                    clear_storage: false,
                    storage: vec![],
                    new_code: None,
                },
            ],
        });
        assert_eq!(r, Err(CommitError::BalanceOverflow([2; 20])));
        assert_eq!(st.account_count(), 0);
    }

    #[test]
    fn block_hash_window() {
        let mut st = EvmStateAdapter::new();
        st.record_block_hash(10, [0xaa; 32]);
        assert_eq!(EvmDatabase::block_hash(&st, 10), [0xaa; 32]);
        assert_eq!(EvmDatabase::block_hash(&st, 11), missing_block_hash(11));
        st.record_block_hash(10 + BLOCK_HASH_WINDOW, [0xbb; 32]);
        assert_eq!(EvmDatabase::block_hash(&st, 10), [0xaa; 32], "the oldest block BLOCKHASH can name");
        st.record_block_hash(11 + BLOCK_HASH_WINDOW, [0xcc; 32]);
        assert_eq!(EvmDatabase::block_hash(&st, 10), missing_block_hash(10), "pruned");
    }
}
