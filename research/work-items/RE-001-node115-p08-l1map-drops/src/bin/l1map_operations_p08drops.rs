#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../../../RE-001-node115-alt-l1map-ops/src/layouts.rs"]
mod layouts;
use layouts::*;

/// 0x288-byte row whose destructor stays a separate call that can unwind (layout stand-in).
pub struct Opaque288([u64; 81]);
impl Drop for Opaque288 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(self.0[0]) == 7 {
            panic!()
        }
    }
}

/// Declaration order is memory order: the vector at 0, the map at 0x18.
#[repr(C)]
pub struct RowsAndMap288(pub Vec<Opaque288>, pub L1Map<Bytes<20>, Vec<u64>>);

/// 0x278-byte row whose destructor stays a separate call that can unwind (layout stand-in).
pub struct Opaque278([u64; 79]);
impl Drop for Opaque278 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(self.0[0]) == 7 {
            panic!()
        }
    }
}

/// Declaration order is memory order: the vector at 0, the map at 0x18.
#[repr(C)]
pub struct RowsAndMap278(pub Vec<Opaque278>, pub L1Map<Bytes<20>, Vec<u64>>);

/// Other users of the same map, as in the node, so its tree iterator stays out of line.
mod others {
    operations! {
        bytes20_vec: Bytes<20> => Vec<u64>;
    }
}

pub fn main() {
    others::main();
    black_box(std::ptr::drop_in_place::<RowsAndMap288> as unsafe fn(*mut RowsAndMap288));
    black_box(std::ptr::drop_in_place::<RowsAndMap278> as unsafe fn(*mut RowsAndMap278));
}
