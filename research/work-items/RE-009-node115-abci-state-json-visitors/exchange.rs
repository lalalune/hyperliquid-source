//! Layout witness for the JSON reader, based on RE-009-i3923-abci-json-restore.
//! Field names, maps, padding and modes are synthetic. They give serde a
//! nontrivial child reader, cleanup glue and the observed discriminant niche.
use serde::Deserialize;
use std::collections::BTreeMap;
use std::mem::{align_of, size_of, MaybeUninit};

#[derive(Deserialize)]
#[repr(u32)]
pub enum Mode {
    A,
    B,
}

type EntryMap = BTreeMap<u64, String>;

#[derive(Deserialize)]
#[repr(C)]
pub struct Exchange {
    pub mode: Mode,
    pad: u32,
    pub field0: EntryMap,
    field1: EntryMap,
    field2: EntryMap,
    field3: EntryMap,
    field4: EntryMap,
    field5: EntryMap,
    field6: EntryMap,
    field7: EntryMap,
    field8: EntryMap,
    field9: EntryMap,
    field10: EntryMap,
    field11: EntryMap,
    field12: EntryMap,
    field13: EntryMap,
    field14: EntryMap,
    field15: EntryMap,
    #[serde(skip, default = "empty")]
    padding: [u64; 1218],
    pub tail: [u64; 2],
}

fn empty() -> [u64; 1218] {
    [0; 1218]
}

const _: () = {
    assert!(size_of::<Exchange>() == 0x27a8);
    assert!(align_of::<Exchange>() == 8);
};

// Keeping the allocation in a dependency lets ThinLTO import it into
// deserialize_struct with its own branch weights.
pub fn allocate() -> Box<MaybeUninit<Exchange>> {
    Box::new_uninit()
}
