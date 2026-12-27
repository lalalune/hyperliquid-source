#![forbid(unsafe_code)]

use dep::{
    Address, Database, EvmStorageSlot, FoldHasher, JournalEntry, JournalLoadError,
    JournaledAccount, StateLoad, SHARED_SEED, U256,
};
use std::hash::{BuildHasher, Hash, Hasher};
use std::hint::black_box;

#[derive(Clone, Default)]
pub struct InnerFoldState {
    pub per_hasher_seed: u64,
}

impl BuildHasher for InnerFoldState {
    type Hasher = FoldHasher;
    #[inline(always)]
    fn build_hasher(&self) -> FoldHasher {
        FoldHasher {
            accumulator: self.per_hasher_seed,
            sponge: 0,
            sponge_len: 0,
            seeds: &SHARED_SEED,
        }
    }
    #[inline(never)]
    #[cold]
    fn hash_one<T: Hash>(&self, x: T) -> u64 {
        let mut h = self.build_hasher();
        x.hash(&mut h);
        let r = h.finish();
        dep::DUMMY_TOUCH.store(r, std::sync::atomic::Ordering::Relaxed);
        r
    }
}

pub struct InnerDb(pub [u64; 4]);

#[inline(never)]
fn db_storage(db: &mut InnerDb, mut addr: Address, mut key: U256) -> U256 {
    db.0[0] ^= 1;
    addr.0[0] ^= 1;
    key.0[0] ^= 1;
    let x = black_box((db.0[0], addr, key));
    U256([x.0 ^ x.2 .0[0], x.1 .0[0] as u64, 0, 0])
}

pub struct DbRef<'a>(pub &'a mut InnerDb);

impl<'a> Database for DbRef<'a> {
    type Error = core::convert::Infallible;
    #[inline]
    fn storage(&mut self, address: Address, index: U256) -> Result<U256, Self::Error> {
        Ok(db_storage(self.0, address, index))
    }
}

fn keep<'a>(
    ja: &'a mut JournaledAccount<'_, DbRef<'_>, InnerFoldState, JournalEntry>,
    k: U256,
    s: bool,
) -> Result<StateLoad<&'a mut EvmStorageSlot>, JournalLoadError<core::convert::Infallible>> {
    ja.sload_concrete_error(k, s)
}

fn main() {
    black_box(
        keep as for<'a, 'b, 'c> fn(
            &'a mut JournaledAccount<'b, DbRef<'c>, InnerFoldState, JournalEntry>,
            U256,
            bool,
        ) -> Result<
            StateLoad<&'a mut EvmStorageSlot>,
            JournalLoadError<core::convert::Infallible>,
        >,
    );
    black_box(dep::up_push_journal as fn(_, _));
    black_box(dep::up_insert_slot as fn(_, _, _));
}

#[cfg(test)]
mod tests {
    use super::*;
    use dep::{Account, AccountId, AccountInfo, FoldState, NonMaxU32, TransactionId};
    use std::collections::{HashMap, HashSet};
    use std::mem::{offset_of, size_of};

    fn make_account(status: u8, account_id: Option<AccountId>, tx_id: TransactionId) -> Account {
        Account {
            storage: HashMap::with_hasher(FoldState { per_hasher_seed: 7 }),
            info: AccountInfo {
                balance: U256([0; 4]),
                nonce: 0,
                code_hash: [0; 32],
                account_id,
                code_pad: [0],
            },
            tx_id,
            status,
            orig: None,
        }
    }

    #[test]
    fn layout_matches_node115_offsets() {
        assert_eq!(offset_of!(Account, storage), 0x00);
        assert_eq!(
            offset_of!(Account, info) + offset_of!(AccountInfo, account_id),
            0x78
        );
        assert_eq!(offset_of!(Account, status), 0x8c);
        assert_eq!(size_of::<EvmStorageSlot>(), 0x48);
        assert_eq!(size_of::<JournalEntry>(), 0x58);
    }

    #[test]
    fn vacant_cold_skip_and_db_load_with_journal() {
        let tx = TransactionId::new(1).unwrap();
        let addr = Address([0x11; 20]);
        let key = U256([42, 0, 0, 0]);
        let mut acc = make_account(0, None, tx);
        let mut journal: Vec<JournalEntry> = Vec::new();
        let al: HashMap<Address, HashSet<U256, InnerFoldState>, FoldState> =
            HashMap::with_hasher(FoldState { per_hasher_seed: 13 });
        let mut inner_db = InnerDb([0xaa, 0, 0, 0]);
        let mut db = DbRef(&mut inner_db);
        let mut ja = JournaledAccount {
            address: addr,
            account: &mut acc,
            journal_entries: &mut journal,
            access_list: &al,
            transaction_id: tx,
            db: &mut db,
        };

        assert_eq!(
            ja.sload_concrete_error(key, true),
            Err(JournalLoadError::ColdLoadSkipped)
        );
        assert!(ja.journal_entries.is_empty());

        let loaded = ja.sload_concrete_error(key, false).unwrap();
        assert!(loaded.is_cold);
        assert_eq!(loaded.data.original_value, loaded.data.present_value);
        assert_eq!(ja.journal_entries.len(), 1);
        assert_eq!(
            ja.journal_entries[0],
            JournalEntry::StorageWarmed { address: addr, key }
        );

        let warm = ja.sload_concrete_error(key, true).unwrap();
        assert!(!warm.is_cold);
        assert_eq!(ja.journal_entries.len(), 1);
    }

    #[test]
    fn newly_created_account_returns_zero_without_db_call() {
        let tx = TransactionId::new(2).unwrap();
        let addr = Address([0x22; 20]);
        let key = U256([9, 8, 7, 6]);
        let mut acc = make_account(1, Some(AccountId(NonMaxU32::new(5).unwrap())), tx);
        let mut journal: Vec<JournalEntry> = Vec::new();
        let al: HashMap<Address, HashSet<U256, InnerFoldState>, FoldState> =
            HashMap::with_hasher(FoldState { per_hasher_seed: 17 });
        let mut inner_db = InnerDb([0x55, 0, 0, 0]);
        let mut db = DbRef(&mut inner_db);
        let mut ja = JournaledAccount {
            address: addr,
            account: &mut acc,
            journal_entries: &mut journal,
            access_list: &al,
            transaction_id: tx,
            db: &mut db,
        };

        let loaded = ja.sload_concrete_error(key, false).unwrap();
        assert!(loaded.is_cold);
        assert_eq!(loaded.data.present_value, U256([0; 4]));
        assert_eq!(db.0 .0[0], 0x55);
    }

    #[test]
    fn occupied_stale_tx_warm_via_access_list_resets_original() {
        let tx1 = TransactionId::new(1).unwrap();
        let tx2 = TransactionId::new(2).unwrap();
        let addr = Address([0x33; 20]);
        let key = U256([100, 0, 0, 0]);
        let mut acc = make_account(0, None, tx1);
        acc.storage.insert(
            key,
            EvmStorageSlot {
                original_value: U256([1, 0, 0, 0]),
                present_value: U256([999, 0, 0, 0]),
                transaction_id: tx1,
                is_cold: false,
            },
        );
        let mut inner_set = HashSet::with_hasher(InnerFoldState { per_hasher_seed: 23 });
        inner_set.insert(key);
        let mut al = HashMap::with_hasher(FoldState { per_hasher_seed: 29 });
        al.insert(addr, inner_set);

        let mut journal: Vec<JournalEntry> = Vec::new();
        let mut inner_db = InnerDb([0; 4]);
        let mut db = DbRef(&mut inner_db);
        let mut ja = JournaledAccount {
            address: addr,
            account: &mut acc,
            journal_entries: &mut journal,
            access_list: &al,
            transaction_id: tx2,
            db: &mut db,
        };

        let res = ja.sload_concrete_error(key, true).unwrap();
        assert!(!res.is_cold);
        assert_eq!(res.data.original_value, U256([999, 0, 0, 0]));
        assert_eq!(res.data.transaction_id, tx2);
        assert!(ja.journal_entries.is_empty());
    }
}
