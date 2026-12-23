// SPDX-License-Identifier: MIT
// RE-001-node115-p06-multisig-set: #115 0x3bf1740, matched outside its relocation fields. The function checks
// 1 <= threshold <= users.len() (else Error tag 0x122) and users.len() <= 10 (else tag 0x126), then stores
// (users, threshold) under a 20-byte key in an L1Map<Address, (BTreeMap<Address, ()>, u64)>. The body is kept
// in the same crate as the 0x3bf12b0 removal (address_map_remove), which keeps L1Map::remove and the
// collect consumers in the build exactly as in RE-001-node115-p06-address-map-remove.
mod galloc {
    #[global_allocator]
    static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
}

// The 418-variant, 112-byte Error layout of RE-005 / RE-001-i3925-vaults-error-drop, unchanged.
include!("tags.rs");

// A copy of RE-001-node115-alt-l1map-insert/src/l1_map.rs with #[inline] on L1Map::remove, ::insert and ::entry and a
// match-bodied VacantEntry::insert_entry / insert (diff in offline.log).
#[allow(dead_code)]
mod l1_map;
use l1_map::L1Map;
use std::collections::BTreeMap;

// state::Address is 20 bytes compared with memcmp. The value type is the one in the label of the registered
// FromIterator window 0x3884c80: (BTreeMap<state::Address, ()>, u64).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
pub type InnerTree = BTreeMap<Address, ()>;
pub type Value = (InnerTree, u64);
pub type Map = L1Map<Address, Value>;

#[inline(never)]
pub fn address_map_remove(m: &mut Map, k: &Address) -> Result<(), Error> {
    if m.remove(k).is_none() { return Err(Error::E295) }
    Ok(())
}

#[inline(never)]
pub fn address_map_set_users(m: &mut Map, user: &Address, users: InnerTree, threshold: u64) -> Result<(), Error> {
    if threshold == 0 || threshold > users.len() as u64 { return Err(Error::E290) }
    if users.len() > 10 { return Err(Error::E294) }
    let value = (users, threshold);
    match m.entry(*user) {
        l1_map::Entry::Vacant(e) => { e.insert(value); }
        l1_map::Entry::Occupied(mut e) => { e.insert(value); }
    }
    Ok(())
}
// Second consumers of the two tree types (shared-findings): with them rustc inlines BTreeMap::drop as #115 does.
#[inline(never)]
pub fn outer_rows(t: BTreeMap<Address, Value>) -> Vec<(Address, Value)> { t.into_iter().collect() }
#[inline(never)]
pub fn inner_rows(t: InnerTree) -> Vec<(Address, ())> { t.into_iter().collect() }

// #115 calls 0x3bf12b0 through the GOT slot 0x64e7930; taking the address keeps the function out of line.
#[unsafe(no_mangle)]
pub fn keep() -> [*const (); 4] { [address_map_set_users as *const (), address_map_remove as *const (), outer_rows as *const (), inner_rows as *const ()] }
