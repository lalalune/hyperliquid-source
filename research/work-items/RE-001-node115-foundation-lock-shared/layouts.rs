// Drop-layout probes. The source-level application types are unknown.
use std::collections::{BTreeMap, BTreeSet};
pub type Compact = (Vec<[u8; 5]>, u64);
pub type Large = (Vec<Front>, Vec<Middle>, Vec<Back>, u64);
#[repr(C)]
pub struct Middle {
    a: String,
    b: String,
    fields: [u64; 2],
    left: BTreeMap<u32, u32>,
    right: BTreeMap<u32, u32>,
}
#[repr(C)]
pub struct Front {
    a: String,
    b: String,
    c: String,
    d: String,
    e: String,
    f: Option<String>,
    tail: [u64; 2],
}
#[repr(C)]
pub struct Back {
    name: String,
    data: l1_map::L1Map<u8, BTreeSet<[u8; 20]>>,
    tail: [u64; 3],
}
