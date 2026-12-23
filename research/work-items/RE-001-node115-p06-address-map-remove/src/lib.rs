// SPDX-License-Identifier: MIT
// RE-001-node115-p06-address-map-remove: #115 0x3bf12b0, removal of a 20-byte key from an L1Map whose
// value is (BTreeMap<Address, ()>, u64), failing with Error tag 0x127 (variant 295) when the key is absent.
mod galloc {
    #[global_allocator]
    static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
}

// The 418-variant, 112-byte Error layout of RE-005 / RE-001-i3925-vaults-error-drop, unchanged.
include!("tags.rs");

// A copy of RE-001-node115-alt-l1map-insert/src/l1_map.rs with #[inline] added to L1Map::remove (diff in offline.log).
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

// Second consumers of the two tree types (shared-findings): with them rustc inlines BTreeMap::drop as #115 does.
#[inline(never)]
pub fn outer_rows(t: BTreeMap<Address, Value>) -> Vec<(Address, Value)> { t.into_iter().collect() }
#[inline(never)]
pub fn inner_rows(t: InnerTree) -> Vec<(Address, ())> { t.into_iter().collect() }

// #115 calls 0x3bf12b0 through the GOT slot 0x64e7930; taking the address keeps the function out of line.
#[unsafe(no_mangle)]
pub fn keep() -> [*const (); 3] { [address_map_remove as *const (), outer_rows as *const (), inner_rows as *const ()] }
