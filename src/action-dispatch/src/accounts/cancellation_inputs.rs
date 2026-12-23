//! Typed, owned model of the 88-byte market user value. Construct from
//! decoded collections only. Never cast raw market bytes to these types.
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub type Payload = [u64; 27];

pub enum Additional {
    Tree(BTreeMap<u64, Payload>),
    Deque(VecDeque<(u64, Payload)>),
}

#[repr(C)]
pub struct Orders {
    pub opaque: [u64; 4],
    pub additional: Additional,
    pub indices: BTreeSet<usize>,
}

/// Selected fields from a 0x110-byte market slot.
#[repr(C)]
pub struct Slot {
    pub tag: u32,
    pub prefix: [u8; 188],
    pub reduce_only: u8,
    pub body: [u8; 47],
    pub id: u64,
    pub tail: [u64; 3],
}

impl Orders {
    /// Yield the inputs to collection, retaining duplicates. The fourth
    /// argument of 0x23f64c0 is independent of the cancellation reason.
    pub fn candidates(&self, slots: &[Slot], mode: u32, mut emit: impl FnMut(u64)) {
        for &index in &self.indices {
            let Some(slot) = slots.get(index) else {
                continue;
            };
            if slot.tag != 2 && (mode != 0 || slot.reduce_only != 1) {
                emit(slot.id);
            }
        }
        if mode != 0 {
            match &self.additional {
                Additional::Tree(tree) => tree.keys().copied().for_each(emit),
                Additional::Deque(rows) => rows.iter().map(|row| row.0).for_each(emit),
            }
        }
    }
}
