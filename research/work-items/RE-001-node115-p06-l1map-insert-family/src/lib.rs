// SPDX-License-Identifier: MIT
// RE-001-node115-p06-l1map-insert-family: out-of-line base/src/l1_map L1Map::insert monomorphizations of #115.
// Key and value types are layout stand-ins (sizes, field offsets and drop shape read from #115); the map, entry
// and wrapper code is in l1_map/mod.rs and l1_map/entry.rs. Every insert has two never-inlined callers in
// l1_map/mod.rs that ignore the result, as the #115 callers do.
mod galloc {
    #[global_allocator]
    static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
}

#[allow(dead_code)]
mod l1_map;
pub use l1_map::L1Map;

/// 0x3cdd700: 20-byte key (state::Address layout).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
/// 0x3cdd700: 88-byte value, owned byte buffers at +0 and +0x18 (drop 0x3d11330), 40 bytes without drop.
pub struct Profile { pub a: String, pub b: String, pub c: [u64; 5] }

pub use l1_map::{put_a, put_b};
#[unsafe(no_mangle)]
pub fn keep() -> [*const (); 2] { [put_a as *const (), put_b as *const ()] }
