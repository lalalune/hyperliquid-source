// SPDX-License-Identifier: MIT
// Candidate for the node #115 functions 0x37141b0 (key membership) and 0x36ca940 (key to address) of a two-level L1Map store.
// Only object code is compared; nothing here is executed against the node.
mod galloc {
    use tikv_jemallocator::Jemalloc;
    #[global_allocator]
    static GLOBAL: Jemalloc = Jemalloc;
}
include!("tags.rs");
pub mod l1_map;
use l1_map::L1Map;

/// Inner rows: 32-byte keys, 72-byte values (row stride 0x68 in the out-of-line search 0x4559a60).
pub struct Slot {
    pub map: L1Map<[u8; 32], [u64; 9]>,
    pub a: u64,
    pub b: u64,
}

/// Outer map keyed by a u64 read from +0x58 of the receiver.
pub struct Outer {
    pub map: L1Map<u64, Slot>,
    pub pad: [u64; 7],
    pub key: u64,
}

fn contains_key<V>(m: &L1Map<[u8; 32], V>, key: &[u8; 32]) -> bool {
    match m {
        L1Map::Small(d) => d.binary_search_by(|(k, _)| k.cmp(key)).is_ok(),
        L1Map::Large(t) => t.contains_key(key),
    }
}

#[unsafe(no_mangle)]
pub fn l1_two_level_contains(o: &Outer, key: &[u8; 32]) -> bool {
    let h = o.key;
    let r: Result<&Slot, Error> = o.map.get(&h).ok_or_else(|| Error::E155);
    r.map(|s| contains_key(&s.map, key)).unwrap_or(false)
}

// The #115 error drop glue 0x36dae30 has many callers; these exports give the candidate glue other users too.
#[unsafe(no_mangle)]
pub unsafe fn drop_error(e: *mut Error) { unsafe { core::ptr::drop_in_place(e) } }
#[unsafe(no_mangle)]
pub unsafe fn drop_error2(e: *mut Error) { unsafe { core::ptr::drop_in_place(e) } }

impl Outer {
    fn snapshot(&self, epoch: u64) -> Result<&Slot, Error> {
        self.map.get(&epoch).ok_or_else(|| Error::E155)
    }
}

/// 0x36ca940: the 20 bytes at +0x20 of the inner value stored under an exact 32-byte key.
/// The inner miss error is built eagerly (ok_or), so the hit path drops it, as in the target.
#[unsafe(no_mangle)]
pub fn key_to_address(o: &Outer, key: &[u8; 32], epoch: u64) -> Result<[u8; 20], Error> {
    let s = o.snapshot(epoch)?;
    let v = s.map.get(key).ok_or(Error::E152)?;
    let a: &[u8; 20] = unsafe { &*((v as *const [u64; 9] as *const u8).add(0x20) as *const [u8; 20]) };
    Ok(*a)
}
