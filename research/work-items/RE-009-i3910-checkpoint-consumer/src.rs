// Static ABI probe for the commit call through GOT 0x64e9538 in node #115.
// The verifier stages the allocator from RE-009-node115-abci-root-node-drop.
#![allow(dead_code)]
use revm_database_interface::DatabaseCommit;
use revm_state::{
    primitives::{Address, B256, KECCAK_EMPTY, U256},
    Account, AccountInfo, AccountStatus, EvmState, EvmStorageSlot,
};
use std::{
    mem::{offset_of, size_of},
    sync::LazyLock,
};

include!("alloc.rs");

struct Key(Address, U256);

#[repr(C)]
struct Row {
    balance: U256,
    hash: B256,
    nonce: u64,
}

// Only model the three prefixes used by this commit and its account helper.
type Table = [u64; 289];

#[repr(C)]
pub struct Db {
    account: Table,
    code: Table,
    storage: Table,
}

const _: () = {
    assert!(size_of::<EvmState>() == 40);
    assert!(size_of::<(Address, Account)>() == 168);
    assert!(offset_of!((Address, Account), 0) == 0);
    assert!(offset_of!((Address, Account), 1) == 24);
    assert!(size_of::<Account>() == 144);
    assert!(offset_of!(Account, storage) == 0);
    assert!(offset_of!(Account, info) == 40);
    assert!(offset_of!(Account, transaction_id) == 136);
    assert!(offset_of!(Account, status) == 140);
    assert!(AccountStatus::Touched.bits() == 4);
    assert!(AccountStatus::SelfDestructed.bits() == 2);
    assert!(size_of::<AccountInfo>() == 88);
    assert!(offset_of!(AccountInfo, balance) == 0);
    assert!(offset_of!(AccountInfo, code_hash) == 32);
    assert!(offset_of!(AccountInfo, nonce) == 64);
    assert!(offset_of!(AccountInfo, code) == 72);
    assert!(size_of::<(U256, EvmStorageSlot)>() == 104);
    assert!(offset_of!((U256, EvmStorageSlot), 1) == 32);
    assert!(offset_of!(EvmStorageSlot, original_value) == 0);
    assert!(offset_of!(EvmStorageSlot, present_value) == 32);
    assert!(offset_of!(EvmStorageSlot, is_cold) == 68);
    assert!(size_of::<Row>() == 72);
    assert!(offset_of!(Key, 0) == 32);
    assert!(offset_of!(Key, 1) == 0);
    assert!(size_of::<Key>() == 56);
    assert!(offset_of!(Db, code) == 0x908);
    assert!(offset_of!(Db, storage) == 0x1210);
};

extern "Rust" {
    fn commit_account(db: &mut Db, address: &Address, info: AccountInfo) -> Row;
    fn remove_account_ext(t: &mut Table, address: &Address) -> bool;
    fn remove_batch_ext(t: &mut Table, prefix: &[u8]) -> usize;
    fn remove_slot_ext(t: &mut Table, key: &Key) -> bool;
    fn update_ext(t: &mut Table, key: &Key, value: &U256);
    fn init_mode() -> String;
}

// Model the observed side effect of forcing initialization. The value is unused.
static MODE: LazyLock<String> = LazyLock::new(|| unsafe { init_mode() });

// Local, direct calls in the captured function. The opaque implementations
// remain outside this comparison, as do the imported account and lazy helpers.
#[inline(never)]
unsafe fn remove_account(t: &mut Table, address: &Address) -> bool {
    remove_account_ext(t, address)
}

#[inline(never)]
unsafe fn remove_batch(t: &mut Table, prefix: &[u8]) -> usize {
    remove_batch_ext(t, prefix)
}

#[inline(never)]
unsafe fn remove_slot(t: &mut Table, key: &Key) -> bool {
    remove_slot_ext(t, key)
}

#[inline(never)]
unsafe fn update(t: &mut Table, key: &Key, value: &U256) {
    update_ext(t, key, value)
}

impl DatabaseCommit for Db {
    #[no_mangle]
    fn commit(&mut self, changes: EvmState) {
        for (ref address, account) in changes {
            if !account.is_touched() {
                continue;
            }
            if account.is_selfdestructed() {
                LazyLock::force(&MODE);
                unsafe {
                    remove_account(&mut self.account, address);
                    remove_batch(&mut self.storage, &address.into_array());
                }
                continue;
            }

            let actual = unsafe { commit_account(self, address, account.info) };
            let Row {
                balance,
                nonce,
                hash,
            } = actual;
            if balance.is_zero() && nonce == 0 && hash == KECCAK_EMPTY {
                continue;
            }

            for (ref index, slot) in account.storage {
                if !slot.is_changed() {
                    continue;
                }
                let value = slot.present_value;
                let key = Key(*address, *index);
                unsafe {
                    if value.is_zero() {
                        remove_slot(&mut self.storage, &key);
                    } else {
                        update(&mut self.storage, &key, &value);
                    }
                }
            }
        }
    }
}

// An additional slice caller keeps the general length argument at the
// remove_batch boundary. No claim about the identity of that caller.
pub unsafe fn remove_prefix(t: &mut Table, prefix: &[u8]) -> usize {
    remove_batch(t, prefix)
}
