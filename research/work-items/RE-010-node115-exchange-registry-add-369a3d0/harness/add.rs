//! Registry add of node #115: 0x369a3d0.
//!
//! Independently written. Offsets, sizes and the order of the calls come from the target; names are descriptive and the map is
//! a stand-in that only models the interface of `L1Map::insert`.
#![allow(dead_code)]
use std::hint::black_box;

mod jem;

#[global_allocator]
static ALLOC: jem::Jem = jem::Jem;

pub mod l1_map {
    use std::hint::black_box;

    /// 48 bytes.
    pub struct L1Map<K, V> {
        rows: Vec<(K, V)>,
        extra: [u64; 3],
    }

    impl<K: Ord, V> L1Map<K, V> {
        #[inline(never)]
        pub fn insert(&mut self, key: K, value: V) -> Option<V> {
            self.extra[0] += 1;
            if black_box(0u8) == 99 {
                panic!()
            }
            match self.rows.binary_search_by(|(k, _)| k.cmp(&key)) {
                Ok(i) => Some(std::mem::replace(&mut self.rows[i].1, value)),
                Err(i) => {
                    self.rows.insert(i, (key, value));
                    None
                }
            }
        }
    }
}

pub mod registry {
    use super::l1_map::L1Map;
    use std::collections::{BTreeMap, VecDeque};

    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Address(pub [u8; 20]);

    /// 176 bytes without a drop.
    #[derive(Clone, Copy)]
    pub enum Record {
        A([u64; 21]),
        B([u64; 20]),
    }

    pub enum Rows {
        Small(VecDeque<(u64, [u64; 4])>),
        Large(BTreeMap<u64, [u64; 4]>),
    }

    /// 56 bytes with a map to drop.
    pub struct Account {
        pub rows: Rows,
        pub words: [u64; 3],
    }

    #[repr(C)]
    pub struct Entry {
        pub record: Record,
        /// +0xb0
        pub account: Account,
        /// +0xe8
        pub id: u64,
        /// +0xf0
        pub address: Address,
    }

    #[repr(C)]
    pub struct Registry {
        pub head: [u64; 11],
        /// +0x58
        pub by_id: L1Map<u64, Record>,
        /// +0x88
        pub by_address: L1Map<Address, Account>,
    }

    impl Registry {
        /// Store the record under the id, then the account under the address; return the account that was there.
        #[inline(never)]
        pub fn add_entry(&mut self, entry: Entry) -> Option<Account> {
            let id = entry.id;
            let address = entry.address;
            let account = entry.account;
            self.by_id.insert(id, entry.record);
            self.by_address.insert(address, account)
        }
    }
}

/// Further callers of the maps and owners of the account, which keep both out of line as in the node.
pub mod users {
    use super::l1_map::L1Map;
    use super::registry::*;
    use std::hint::black_box;

    #[inline(never)]
    pub fn put_record(map: &mut L1Map<u64, Record>, id: u64, record: Record) -> bool {
        map.insert(id, record).is_some()
    }
    #[inline(never)]
    pub fn put_account(map: &mut L1Map<Address, Account>, address: Address, account: Account) -> bool {
        map.insert(address, account).is_some()
    }
    #[inline(never)]
    pub fn drop_account(account: Account) {
        black_box(2);
        drop(account)
    }
    #[inline(never)]
    pub fn drop_accounts(accounts: Vec<Account>) {
        drop(accounts)
    }
}

use registry::*;
use users::*;

fn main() {
    black_box(Registry::add_entry as fn(&mut Registry, Entry) -> Option<Account>);
    black_box((put_record as fn(_, _, _) -> _, put_account as fn(_, _, _) -> _, drop_account as fn(_), drop_accounts as fn(_)));
}
