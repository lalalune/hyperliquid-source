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

    /// Consume the residual ring in logical order without copying spare slots.
    pub(crate) fn into_visits(mut self) -> impl Iterator<Item = Entry> {
        std::iter::from_fn(move || {
            if self.len == 0 {
                return None;
            }
            let entry = self.slots[self.head];
            self.head = (self.head + 1) % self.slots.len();
            self.len -= 1;
            if entry.is_end() {
                self.len = 0;
                return None;
            }
            Some(entry)
        })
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

impl PositionRing {
    /// Logical hit or insertion index for strictly increasing unsigned keys.
    pub fn search(&self, key: u64) -> Result<usize, usize> {
        let first = self.len.min(self.slots.len() - self.head);
        let wrapped = &self.slots[..self.len - first];
        if let Some(pivot) = wrapped.first() {
            match key.cmp(&pivot.key) {
                std::cmp::Ordering::Equal => return Ok(first),
                std::cmp::Ordering::Greater => {
                    return wrapped
                        .binary_search_by_key(&key, |e| e.key)
                        .map(|i| i + first)
                        .map_err(|i| i + first);
                }
                std::cmp::Ordering::Less => {}
            }
        }
        self.slots[self.head..self.head + first].binary_search_by_key(&key, |e| e.key)
    }

    fn slot(&self, index: usize) -> usize {
        (self.head + index) % self.slots.len()
    }

    pub(crate) fn occupied(&mut self, key: u64) -> Option<&mut Position> {
        let slot = self.slot(self.search(key).ok()?);
        Some(&mut self.slots[slot].row)
    }

    /// Consume one match from a sorted ring. A tag-2 hit still shifts
    /// storage and decrements length before returning the absent result.
    pub fn remove(&mut self, key: u64) -> Option<Position> {
        let index = self.search(key).ok()?;
        let removed = self.slots[self.slot(index)];
        let after = self.len - index - 1;
        if index <= after {
            for i in (0..index).rev() {
                let dst = self.slot(i + 1);
                self.slots[dst] = self.slots[self.slot(i)];
            }
            self.head = self.slot(1);
        } else {
            for i in index..self.len - 1 {
                let dst = self.slot(i);
                self.slots[dst] = self.slots[self.slot(i + 1)];
            }
        }
        self.len -= 1;
        (!removed.is_end()).then_some(removed.row)
    }
}

impl PositionRing {
    /// Upsert a valid row into sorted, unique ring storage. A vacancy
    /// requiring tree promotion returns the incoming entry without mutation.
    pub fn upsert(&mut self, entry: Entry) -> Result<Option<Position>, Entry> {
        let index = match self.search(entry.key) {
            Ok(i) => {
                let slot = self.slot(i);
                return Ok(Some(std::mem::replace(
                    &mut self.slots[slot].row,
                    entry.row,
                )));
            }
            Err(_) if self.len >= 64 => return Err(entry),
            Err(i) => i,
        };
        if self.len == self.slots.len() {
            self.grow_full(entry);
        }
        if index <= self.len - index {
            self.head = self.slot(self.slots.len() - 1);
            for i in 0..index {
                let dst = self.slot(i);
                self.slots[dst] = self.slots[self.slot(i + 1)];
            }
        } else {
            for i in (index..self.len).rev() {
                let dst = self.slot(i + 1);
                self.slots[dst] = self.slots[self.slot(i)];
            }
        }
        let dst = self.slot(index);
        self.slots[dst] = entry;
        self.len += 1;
        Ok(None)
    }

    // 0x455e9d0 moves the shorter segment. A tie relocates the high
    // slots to the new end. Spare slots are initialized only for safety.
    fn grow_full(&mut self, filler: Entry) {
        let old = self.len;
        let capacity = (2 * old).max(4);
        self.slots.resize(capacity, filler);
        if self.head == 0 {
            return;
        }
        let high = old - self.head;
        if high <= self.head {
            self.slots.copy_within(self.head..old, capacity - high);
            self.head = capacity - high;
        } else {
            self.slots.copy_within(..self.head, old);
        }
    }
}
