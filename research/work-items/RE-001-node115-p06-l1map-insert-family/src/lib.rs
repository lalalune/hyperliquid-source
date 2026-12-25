// SPDX-License-Identifier: MIT
// RE-001-node115-p06-l1map-insert-family: out-of-line base/src/l1_map L1Map::insert monomorphizations of #115.
// Key and value types are layout stand-ins (sizes, field offsets and drop shape read from #115); the map and
// entry code is in l1_map/mod.rs and l1_map/entry.rs.
// Two kinds of callers, chosen by what #115 shows at the end of each insert:
//  - #115 does not return the Option sret pointer in rax (0x3cdd700): the insert is internal to its callers;
//    put_a / put_b in l1_map/mod.rs call it twice each and drop the result.
//  - #115 returns the sret pointer (0x3cde740, 0x3cdbf10, 0x3cdad90, 0x3ce1720): the insert stays a non-internal function;
//    here its address is taken in keep() and a caller in this file uses the result.
mod galloc {
    #[global_allocator]
    static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
}

#[allow(dead_code)]
mod l1_map;
pub use l1_map::*;

/// 0x3cdd700, 0x3cdbf10: 20-byte key (state::Address layout).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
/// 0x3cdd700: 88-byte value, owned byte buffers at +0 and +0x18 (drop 0x3d11330), 40 bytes without drop.
pub struct Profile { pub a: String, pub b: String, pub c: [u64; 5] }

/// 0x3cde740: L1Map<String, String> (48-byte rows, both buffers freed with alignment 1).
#[inline(never)]
pub fn put_c(m: &mut L1Map<String, String>, k: String, v: String, w: String) -> usize {
    m.insert(k.clone(), v).map_or(0, |x| x.len()) + m.insert(k, w).map_or(0, |x| x.len())
}

/// 0x3cdbf10: 80-byte value: owned buffer at +0, an L1Map with 32-byte rows at +0x18 (drop 0x3d11b20), 24 bytes.
pub struct V80 { pub a: String, pub m: L1Map<u64, [u64; 3]>, pub c: [u64; 3] }
#[inline(never)]
pub fn put_e(m: &mut L1Map<Address, V80>, k: &Address, v: V80, w: V80) -> bool { m.insert(*k, v).is_some() | m.insert(*k, w).is_some() }

/// 0x3cdad90: L1Map<BridgeEpoch, EpochState>, the types of RE-001-node115-p06-epochstate-pop-first.
pub struct ValidatorState { pub delegations: L1Map<[u8; 20], (Vec<u8>, L1Map<u64, Vec<u64>>)>, pub hot: [u8; 20], pub cold: [u8; 20] }
pub struct Time { pub d: i32, pub s: u32, pub f: u32 }
pub struct EpochState { pub validators: L1Map<[u8; 32], ValidatorState>, pub start: Time }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct BridgeEpoch(pub u64);
#[inline(never)]
pub fn put_k(m: &mut L1Map<BridgeEpoch, EpochState>, k: BridgeEpoch, j: BridgeEpoch, v: EpochState, w: EpochState) -> bool {
    m.insert(k, v).is_some() | m.insert(j, w).is_some()
}

/// 0x3ce1720: L1Map<u64, BTreeSet<state::Address>> (32-byte rows; value drop 0x392ea10 walks 232-byte leaves).
#[inline(never)]
pub fn put_l(m: &mut L1Map<u64, std::collections::BTreeSet<Address>>, k: u64, j: u64, v: std::collections::BTreeSet<Address>, w: std::collections::BTreeSet<Address>) -> bool {
    m.insert(k, v).is_some() | m.insert(j, w).is_some()
}

#[unsafe(no_mangle)]
pub fn keep() -> [*const (); 10] {
    [put_a as *const (), put_b as *const (), put_c as *const (), L1Map::<String, String>::insert as *const (),
     put_e as *const (), L1Map::<Address, V80>::insert as *const (), put_k as *const (),
     L1Map::<BridgeEpoch, EpochState>::insert as *const (), put_l as *const (),
     L1Map::<u64, std::collections::BTreeSet<Address>>::insert as *const ()]
}
