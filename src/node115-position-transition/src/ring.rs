//! Physical position storage, ring alternative at #115 VA 0x4205f50.
use crate::merge::Position;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Entry {
    pub key: u64,
    pub row: Position,
}

const _: () = assert!(size_of::<Entry>() == 72);

impl Entry {
    fn is_end(&self) -> bool {
        self.row.header[..4] == 2_u32.to_le_bytes()
    }
}

/// Initialized backing slots for offline reconstruction. Only the live
/// interval has meaning. The vector length models the target capacity.
#[derive(Debug)]
pub struct PositionRing {
    slots: Vec<Entry>,
    head: usize,
    len: usize,
}

impl PositionRing {
    /// Reject invalid dimensions at the model boundary.
    pub fn from_slots(slots: Vec<Entry>, head: usize, len: usize) -> Option<Self> {
        (len <= slots.len() && head < slots.len().max(1)).then_some(Self { slots, head, len })
    }

    /// Capacity, head and live length, excluding the backing pointer.
    pub fn shape(&self) -> (usize, usize, usize) {
        (self.slots.len(), self.head, self.len)
    }

    /// First-pass clone at 0x4205fb0 copies the entire live region,
    /// including any end marker. Traversal tests the marker separately.
    pub fn snapshot(&self) -> Self {
        let first = self.len.min(self.slots.len() - self.head);
        let mut slots = Vec::with_capacity(self.len);
        slots.extend_from_slice(&self.slots[self.head..self.head + first]);
        slots.extend_from_slice(&self.slots[..self.len - first]);
        Self {
            slots,
            head: 0,
            len: self.len,
        }
    }

    /// Visit through exhaustion or the first tag 2. Both loops advance
    /// the iterator's own head and length before checking the tag.
    pub fn visits(&self) -> impl Iterator<Item = &Entry> {
        self.slots[self.head..]
            .iter()
            .chain(&self.slots[..self.head])
            .take(self.len)
            .take_while(|entry| !entry.is_end())
    }
}
