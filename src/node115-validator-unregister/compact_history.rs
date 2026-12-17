/// Borrowed compact history at state +0x48 in #115. The caller resolves
/// the data pointer separately and supplies the entire physical allocation.
pub struct CompactHistory<'a> {
    slots: &'a [[u8; 80]],
    head: usize,
    len: usize,
}

impl<'a> CompactHistory<'a> {
    /// Reject tree storage and inconsistent snapshot dimensions before mutation.
    /// The middle pointer word is opaque and never dereferenced here.
    pub fn from_snapshot(header: &[u8; 32], slots: &'a [[u8; 80]]) -> Option<Self> {
        let word =
            |offset: usize| u64::from_le_bytes(header[offset..offset + 8].try_into().unwrap());
        let capacity = word(0);
        if capacity >= 1 << 63 || capacity != slots.len() as u64 {
            return None;
        }
        let head = usize::try_from(word(16)).ok()?;
        let len = usize::try_from(word(24)).ok()?;
        if len > slots.len() || head >= slots.len().max(1) {
            return None;
        }
        Some(Self { slots, head, len })
    }

    /// Empty history contributes zero to the follow-up record.
    pub fn last_key(&self) -> u64 {
        if self.len == 0 {
            return 0;
        }
        let mut tail = self.head + self.len - 1;
        if tail >= self.slots.len() {
            tail -= self.slots.len();
        }
        u64::from_le_bytes(self.slots[tail][..8].try_into().unwrap())
    }
}
