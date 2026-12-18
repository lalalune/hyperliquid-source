#![allow(dead_code)]
//! Typed map and address operations for the subaccount creation probe.
#![forbid(unsafe_code)]
use ethers_core::abi::AbiEncode;
use ethers_core::types::Address;

/// ("createSubAccount", master, number of existing sub-accounts, time in ms)
pub type SubAccountSeed = (String, Address, u64, u64);

mod err;
mod hash;
mod map;
mod sub_account;
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct User([u8; 20]);
impl std::hash::Hash for User {
    #[inline(always)]
    fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
        h.write(&self.0);
    }
}

pub fn drive() {
    core::hint::black_box(
        indexmap::IndexMap::<User, User>::insert
            as fn(&mut indexmap::IndexMap<User, User>, User, User) -> Option<User>,
    );
    core::hint::black_box(
        map::SubAccountsByMaster::entry
            as fn(
                &mut map::SubAccountsByMaster,
                User,
            ) -> indexmap::map::Entry<User, Vec<sub_account::SubAccount>>,
    );
    core::hint::black_box(
        indexmap::map::Entry::<User, Vec<sub_account::SubAccount>>::or_default
            as fn(
                indexmap::map::Entry<'static, User, Vec<sub_account::SubAccount>>,
            ) -> &'static mut Vec<sub_account::SubAccount>,
    );
    core::hint::black_box(other_key as fn(&mut indexmap::IndexMap<Key, u64>, &Key));
    sub_account::anchor();
    core::hint::black_box(lookups as fn(&mut map::SubAccountsByMaster, &User));
    core::hint::black_box(map::SubAccountsByMaster::get::<User>);
    core::hint::black_box(map::SubAccountsByMaster::get_mut::<User>);
    core::hint::black_box(map::SubAccountsByMaster::get_full::<User>);
    core::hint::black_box(map::SubAccountsByMaster::get_index_of::<User>);
    core::hint::black_box(<SubAccountSeed as AbiEncode>::encode as fn(SubAccountSeed) -> Vec<u8>);
}

fn lookups(m: &mut map::SubAccountsByMaster, k: &User) {
    use std::hint::black_box;
    black_box(m.get(black_box(k)));
    black_box(m.get_mut(black_box(k)));
    black_box(m.get_index_of(black_box(k)));
    black_box(m.get_full(k));
    black_box(m.insert(*k, Vec::new()));
    black_box(m.entry(*k).or_default());
    black_box(m.contains_key(k));
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Key([u8; 16]);
impl std::hash::Hash for Key {
    fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
        h.write(&self.0);
    }
}

fn other_key(m: &mut indexmap::IndexMap<Key, u64>, k: &Key) {
    use std::hint::black_box;
    black_box(m.get(k));
    black_box(m.get_mut(k));
    black_box(m.insert(*k, 1));
    black_box(m.contains_key(k));
}
