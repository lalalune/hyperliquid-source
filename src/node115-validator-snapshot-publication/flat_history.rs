//! Physical flat arm of #115 history removal (0x3ceb2f0) and its publisher guard.
//! Rows are offline bytes. Embedded pointers and padding remain opaque.
pub type Row = [u8; 56];

/// Only the word at output +8 is defined for an empty pop.
pub const EMPTY_VALUE: u64 = (1 << 63) + 1;

/// Logical removal advances this cursor without clearing the backing slot.
/// The live rows must be in ascending epoch order for publisher pruning.
pub struct FlatHistory<'a> {
    slots: &'a [Row],
    head: usize,
    len: usize,
}

impl<'a> FlatHistory<'a> {
    /// Pass all capacity slots in physical order. Reject malformed offline
    /// metadata before indexing. Native callers already maintain these bounds.
    pub fn new(slots: &'a [Row], head: usize, len: usize) -> Option<Self> {
        if len > slots.len() || head >= slots.len().max(1) {
            return None;
        }
        Some(Self { slots, head, len })
    }

    pub fn cursor(&self) -> (usize, usize) {
        (self.head, self.len)
    }

    /// Return the old key and complete snapshot together, or the empty value tag.
    pub fn pop_min(&mut self) -> Result<&'a Row, u64> {
        if self.len == 0 {
            return Err(EMPTY_VALUE);
        }
        let row = &self.slots[self.head];
        self.head += 1;
        if self.head == self.slots.len() {
            self.head = 0;
        }
        self.len -= 1;
        Ok(row)
    }

    /// One iteration of 0x36caf07..0x36cb055. The selected epoch itself is protected.
    pub fn prune_one(&mut self, selected_epoch: u64) -> Option<&'a Row> {
        if self.len <= 1_000 {
            return None;
        }
        let key = u64::from_le_bytes(self.slots[self.head][..8].try_into().unwrap());
        if key < selected_epoch {
            self.pop_min().ok()
        } else {
            None
        }
    }
}
