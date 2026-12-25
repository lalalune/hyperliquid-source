// MIT. Compile-only layout probe for Linux x86-64 node #115. The names are stand-ins.
#![allow(dead_code)]
mod allocator;
#[path = "base/src/l1_map/mod.rs"]
mod l1_map;
use l1_map::L1Map;
use std::{collections::BTreeMap, hint::black_box, mem::size_of};

type Digest = [u8; 32];
type Address = [u8; 20];
type Payload = [u64; 9];

#[repr(C)]
struct Value(L1Map<Digest, Payload>, L1Map<Address, Payload>);

const _: () = {
    assert!(size_of::<(Digest, Payload)>() == 104 && size_of::<(Address, Payload)>() == 96);
    assert!(size_of::<Value>() == 64 && size_of::<(Digest, Value)>() == 96);
};

fn main() {
    black_box(L1Map::<Digest, Value>::insert as *const ());
    // The digest-keyed tree has a second by-value reader, so its iterator step stays a separate function.
    // With `--cfg second`, the address-keyed tree gets one too (negative control).
    walk::<Digest>(black_box(Default::default()));
    #[cfg(second)]
    walk::<Address>(black_box(Default::default()));
}

#[inline(never)]
fn walk<K>(map: BTreeMap<K, Payload>) {
    for row in map {
        black_box(row);
    }
}
