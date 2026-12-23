//! Typed, owned model of the 88-byte market user value. Construct from
//! decoded collections only. Never cast raw market bytes to these types.
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Owned layout inferred from the two cleanup loops. Only the allocation
/// strides and offsets are established. The leading option supplies the
/// niche for the shifted form. These are decoded values, never wire types.
#[repr(C)]
#[derive(Default)]
pub struct PayloadFields {
    pub leading: Option<u64>,
    pub prefix: [u64; 4],
    pub words: Vec<u64>,
    pub middle: [u64; 2],
    pub blocks: Option<Vec<[u64; 4]>>,
    pub tail: [u64; 12],
}

pub enum Payload {
    Inline(PayloadFields, u64),
    Shifted(PayloadFields),
}

pub enum Additional {
    Tree(BTreeMap<u64, Payload>),
    Deque(VecDeque<(u64, Payload)>),
}

/// Declaration order follows destruction at 0x243a250 and 0x243a2c0.
pub struct Orders {
    pub indices: BTreeSet<usize>,
    /// Layout model of the allocation at +0. Its element meaning is unknown.
    pub first: VecDeque<u64>,
    pub additional: Additional,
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
