//! Independent recovery of #115 0x3d51f40, the fixed-width unsigned writer.
//! The allocator policy callback models finish_grow failure; storage remains
//! safe Rust. Logical capacity is separate from the host allocator's rounding.
#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum WriteStatus {
    MarkerFailure = 0,
    DataFailure = 1,
    Success = 2,
}

fn growth_capacity(capacity: usize, required: usize) -> Option<usize> {
    let requested = capacity.checked_mul(2)?.max(required).max(8);
    (requested <= isize::MAX as usize).then_some(requested)
}

pub struct Buffer {
    bytes: Vec<u8>,
    capacity: usize,
}

impl Buffer {
    pub fn new(prefix: &[u8], capacity: usize) -> Option<Self> {
        if prefix.len() > capacity || capacity > isize::MAX as usize {
            return None;
        }
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(capacity).ok()?;
        bytes.extend_from_slice(prefix);
        Some(Self { bytes, capacity })
    }

    pub fn bytes(&self) -> &[u8] { &self.bytes }
    pub fn capacity(&self) -> usize { self.capacity }

    fn grow(&mut self, required: usize, allow: &mut impl FnMut(usize, usize) -> bool) -> bool {
        // Native valid Vec capacities cannot exceed isize::MAX. Doubling
        // therefore fits usize even when the resulting layout is rejected.
        let Some(requested) = growth_capacity(self.capacity, required) else { return false };
        if !allow(self.capacity, requested) {
            return false;
        }
        if self.bytes.try_reserve_exact(requested - self.bytes.len()).is_err() {
            return false;
        }
        self.capacity = requested;
        true
    }

    /// Always emits ce + four big-endian bytes, even for a small value.
    /// The minimal-width caller selects this helper only between 65536 and u32::MAX.
    /// `allow(old_capacity, requested_capacity)` is called once per layout-valid native
    /// finish_grow request. A rejected data request retains the ce marker.
    #[inline(never)]
    pub fn write_u32(&mut self, value: u32, mut allow: impl FnMut(usize, usize) -> bool) -> WriteStatus {
        if self.bytes.len() == self.capacity
            && !self.grow(self.bytes.len() + 1, &mut allow) {
            return WriteStatus::MarkerFailure;
        }
        self.bytes.push(0xce);
        let Some(required) = self.bytes.len().checked_add(4) else {
            return WriteStatus::DataFailure;
        };
        if required > self.capacity && !self.grow(required, &mut allow) {
            return WriteStatus::DataFailure;
        }
        self.bytes.extend_from_slice(&value.to_be_bytes());
        WriteStatus::Success
    }
}

#[cfg(test)]
mod tests {
    use super::{growth_capacity, Buffer, WriteStatus};
    #[test]
    fn retry_retains_committed_marker_and_prefix() {
        let mut b = Buffer::new(&[0xa5;4],4).unwrap();
        let mut calls = 0;
        assert_eq!(b.write_u32(0x12345678, |_,_| {calls += 1; calls != 2}), WriteStatus::DataFailure);
        assert_eq!(b.bytes(), &[0xa5,0xa5,0xa5,0xa5,0xce]);
        assert_eq!(b.capacity(),8);
        assert_eq!(b.write_u32(0x12345678, |_,_| true), WriteStatus::Success);
        assert_eq!(b.bytes(), &[0xa5,0xa5,0xa5,0xa5,0xce,0xce,0x12,0x34,0x56,0x78]);
        assert_eq!(b.capacity(),16);
    }
    #[test]
    fn layout_boundary_without_large_allocations() {
        let limit = isize::MAX as usize;
        assert_eq!(growth_capacity(0, 1), Some(8));
        assert_eq!(growth_capacity(8, 9), Some(16));
        assert_eq!(growth_capacity(8, 17), Some(17));
        assert_eq!(growth_capacity(limit / 2, limit), Some(limit));
        assert_eq!(growth_capacity(limit / 2 + 1, limit), None);
        assert_eq!(growth_capacity(limit, limit), None);
        assert_eq!(growth_capacity(8, limit + 1), None);
    }
}
