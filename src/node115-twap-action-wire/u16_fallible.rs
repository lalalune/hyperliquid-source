//! Independent MIT recovery of the #115 fixed-u16 writer at 0x3d51d10.
//! Logical capacities and allocation refusal are observable; native pointers are not.
#![forbid(unsafe_code)]

#[derive(Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Status { MarkerFailure = 0, PayloadFailure = 1, Success = 2 }

/// Byte-vector layout request. No large allocation is needed to test this rule.
pub fn request(capacity: usize, required: usize) -> Option<usize> {
    let next = capacity.checked_mul(2)?.max(required).max(8);
    if next > isize::MAX as usize { None } else { Some(next) }
}

pub struct Writer { bytes: Vec<u8>, capacity: usize }
impl Writer {
    pub fn new(prefix: &[u8], capacity: usize) -> Option<Self> {
        if prefix.len() > capacity || capacity > isize::MAX as usize { return None; }
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(capacity).ok()?;
        bytes.extend_from_slice(prefix);
        Some(Self { bytes, capacity })
    }
    pub fn bytes(&self) -> &[u8] { &self.bytes }
    pub fn capacity(&self) -> usize { self.capacity }
    fn reserve(&mut self, required: usize, permit: &mut impl FnMut(usize, usize) -> bool) -> bool {
        let Some(next) = request(self.capacity, required) else { return false; };
        if !permit(self.capacity, next) { return false; }
        if self.bytes.try_reserve_exact(next - self.bytes.len()).is_err() { return false; }
        self.capacity = next;
        true
    }
    /// Emits cd and two big-endian bytes, including for values below 256.
    /// A failed second reservation leaves the marker committed.
    pub fn write(&mut self, value: u16, mut permit: impl FnMut(usize, usize) -> bool) -> Status {
        if self.bytes.len() == self.capacity && !self.reserve(self.bytes.len() + 1, &mut permit) {
            return Status::MarkerFailure;
        }
        self.bytes.push(0xcd);
        let Some(end) = self.bytes.len().checked_add(2) else { return Status::PayloadFailure; };
        if end > self.capacity && !self.reserve(end, &mut permit) {
            return Status::PayloadFailure;
        }
        self.bytes.extend_from_slice(&value.to_be_bytes());
        Status::Success
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalid_buffers_and_layout_boundaries() {
        assert!(Writer::new(&[1], 0).is_none());
        assert!(Writer::new(&[], usize::MAX).is_none());
        let m = isize::MAX as usize;
        assert_eq!(request(0, 1), Some(8));
        assert_eq!(request(8, 17), Some(17));
        assert_eq!(request(m / 2, m), Some(m));
        assert_eq!(request(m / 2 + 1, m), None);
        assert_eq!(request(m, m), None);
        assert_eq!(request(0, m + 1), None);
        assert_eq!(request(usize::MAX, 1), None);
    }
}
