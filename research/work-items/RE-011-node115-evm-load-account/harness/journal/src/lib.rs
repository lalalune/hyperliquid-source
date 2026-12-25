//! Account load of the EVM journal: node #115 0x4323870.
use journal_state::*;
use std::collections::{hash_map::Entry as Place, HashMap};
use std::hash::Hash;

/// Journal entry, 0x58 bytes. Only tag 0 is written here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    AccountWarmed { address: Address },
    Storage { address: Address, key: Word, previous: Word },
}
const _: () = assert!(size_of::<Entry>() == 0x58);

pub struct Table {
    pub root: u64,
}

impl Table {
    /// Stand-in for 0x3d48970.
    #[inline(never)]
    fn get(&self, key: Address) -> Result<Option<Row>, DbError> {
        answer(std::hint::black_box(self).root, &key)
    }
}

#[repr(C)]
pub struct EvmDb {
    pub unread: [u64; 4],
    pub accounts: Table,
}

impl EvmDb {
    /// A failed lookup reads as a missing account.
    #[inline]
    fn basic(&self, address: &Address) -> Option<Info> {
        match self.accounts.get(address.clone()).unwrap_or_else(|_| None) {
            Some(row) => Some(row.into()),
            _ => None,
        }
    }
}

pub struct View<'d>(pub &'d EvmDb);

impl View<'_> {
    #[inline]
    fn basic(&mut self, address: &Address) -> Option<Info> {
        self.0.basic(address)
    }
}

pub struct Handle<'a, 'd> {
    pub account: &'a mut Account,
    pub entries: &'a mut Vec<Entry>,
    pub warm: &'a WarmList,
    pub db: &'a mut View<'d>,
    pub transaction: u32,
    pub address: Address,
}
pub struct Loaded<T> {
    pub data: T,
    pub cold: bool,
}
#[derive(Debug, PartialEq)]
pub enum LoadError {
    ColdLoadSkipped,
}

#[repr(C)]
pub struct Inner {
    pub logs: [u64; 3],
    pub entries: Vec<Entry>,
    pub unread_30: [u64; 3],
    pub warm: Warm,
    pub unread_98: [u64; 6],
    pub state: HashMap<Address, Account, State>,
    pub unread_f0: [u64; 6],
    pub transaction: u32,
}

#[cold]
#[inline(always)]
const fn cold_path() {}

#[inline(always)]
const fn unlikely(b: bool) -> bool {
    if b {
        cold_path();
        true
    } else {
        false
    }
}

#[inline]
fn check_cold(warm: &Warm, address: &Address, skip_cold: bool) -> Result<bool, LoadError> {
    let cold = !warm.is_warm(address);
    if cold && skip_cold {
        return Err(LoadError::ColdLoadSkipped);
    }
    Ok(cold)
}

impl Inner {
    #[inline(never)]
    pub fn load_account<'a, 'd>(
        &'a mut self,
        db: &'a mut View<'d>,
        address: Address,
        skip_cold: bool,
    ) -> Result<Loaded<Handle<'a, 'd>>, LoadError> {
        let (account, cold) = match self.state.entry(address) {
            Place::Occupied(place) => {
                let account = place.into_mut();
                let mut cold = account.transaction != self.transaction || account.status & COLD != 0;
                if unlikely(cold) {
                    cold = check_cold(&self.warm, &address, skip_cold)?;
                    account.mark_warm(self.transaction);
                    if account.status & DESTROYED_LOCALLY != 0 {
                        clear(account);
                        account.status &= !DESTROYED_LOCALLY;
                    }
                    account.keep_original();
                    account.status &= !CREATED_LOCALLY;
                    self.entries.push(Entry::AccountWarmed { address });
                }
                (account, cold)
            }
            Place::Vacant(place) => {
                let cold = check_cold(&self.warm, &address, skip_cold)?;
                let account = if let Some(info) = db.basic(&address) {
                    let mut account: Account = info.into();
                    account.transaction = self.transaction;
                    account
                } else {
                    Account::missing(self.transaction)
                };
                if cold {
                    self.entries.push(Entry::AccountWarmed { address });
                }
                (place.insert(account), cold)
            }
        };
        let data = Handle {
            account,
            entries: &mut self.entries,
            warm: &self.warm.list,
            db,
            transaction: self.transaction,
            address,
        };
        Ok(Loaded { data, cold })
    }
}

/// Stand-in for 0x43158c0.
#[inline(never)]
fn clear(account: &mut Account) {
    account.clear()
}

// The rest only shapes the build. In the node the map entry function 0x3ed7040 is in another codegen unit than the
// loader, and the growth function of the entry vector is in the loader's unit. rustc merges small units by size, so
// a second user keeps the entry function out of line and other key types make its unit the larger one.
#[inline(never)]
pub fn status(map: &mut HashMap<Address, Account, State>, address: Address) -> u8 {
    match map.entry(address) {
        Place::Occupied(place) => place.get().status,
        Place::Vacant(place) => place.key().0[3],
    }
}

#[inline(never)]
pub fn second_code() -> Bytecode {
    OTHER.get_or_init(Bytecode::empty).clone()
}

pub mod filler {
    use super::*;
    #[derive(PartialEq, Eq, Hash)]
    pub struct Key<const N: usize>(pub [u64; N]);

    macro_rules! users {
        ($($name:ident $n:literal)*) => {$(
            #[inline(never)]
            pub fn $name(map: &mut HashMap<Key<$n>, u64>, k: u64) -> u64 {
                match map.entry(Key([k; $n])) {
                    Place::Occupied(place) => *place.get(),
                    Place::Vacant(place) => place.key().0[0],
                }
            }
        )*};
    }
    users!(t1 1 t2 2 t3 3 t4 4 t5 5 t6 6 t7 7 t8 8 t9 9 t10 10 t11 11 t12 12);
}
