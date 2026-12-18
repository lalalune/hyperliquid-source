#![allow(dead_code)]
//! Clean-room harness for node #115 0x44e8140: ethers-core 2.0.14
//! `<(String, Address, u64, u64) as AbiEncode>::encode`, the ABI encoder that
//! vaults `new_sub_account_user` (0x366aca0) calls before Keccak-256.
#![forbid(unsafe_code)]
use ethers_core::abi::AbiEncode;
use ethers_core::types::Address;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

/// ("createSubAccount", master, number of existing sub-accounts, time in ms)
pub type SubAccountSeed = (String, Address, u64, u64);

mod err;
mod hash;
mod map;
mod sub_account;
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct User([u8; 20]);
impl std::hash::Hash for User {
    fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
        h.write(&self.0);
    }
}

fn main() {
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
