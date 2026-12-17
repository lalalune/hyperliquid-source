//! Independent valid-buffer recovery of #115 0x3d517e0 and its width helpers.
//! Logical capacity follows the captured writer; host allocation is separate.
extern crate alloc;
use alloc::vec::Vec;

pub struct UintBuffer {
    bytes: Vec<u8>,
    capacity: usize,
}

fn requested_capacity(capacity: usize, required: usize) -> Option<usize> {
    let next = capacity.checked_mul(2)?.max(required).max(8);
    (next <= isize::MAX as usize).then_some(next)
}

impl UintBuffer {
    pub fn new(prefix: &[u8], capacity: usize) -> Option<Self> {
        if prefix.len() > capacity || capacity > isize::MAX as usize { return None; }
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(capacity).ok()?;
        bytes.extend_from_slice(prefix);
        Some(Self { bytes, capacity })
    }
    pub fn bytes(&self) -> &[u8] { &self.bytes }
    pub fn capacity(&self) -> usize { self.capacity }

    fn ensure(&mut self, additional: usize, allow: &mut impl FnMut(usize, usize) -> bool) -> bool {
        let Some(required) = self.bytes.len().checked_add(additional) else { return false };
        if required <= self.capacity { return true; }
        let Some(next) = requested_capacity(self.capacity, required) else { return false };
        if !allow(self.capacity, next) { return false; }
        if self.bytes.try_reserve_exact(next - self.bytes.len()).is_err() { return false; }
        self.capacity = next;
        true
    }

    /// Write the native 16-byte result record, retaining its untouched bytes.
    /// Growth policy sees (old, requested) only for layout-valid requests.
    /// A data failure keeps the committed marker; no partial payload is stored.
    /// The callback must not reenter or mutate this buffer.
    #[inline(never)]
    pub fn write_uint(&mut self, result: &mut [u8; 16], value: u64,
                      mut allow: impl FnMut(usize, usize) -> bool) {
        let (marker, width) = match value {
            0..=127 => (value as u8, 0),
            128..=255 => (0xcc, 1),
            256..=65535 => (0xcd, 2),
            65536..=0xffff_ffff => (0xce, 4),
            _ => (0xcf, 8),
        };
        let status = if !self.ensure(1, &mut allow) { 0u64 } else {
            self.bytes.push(marker);
            if !self.ensure(width, &mut allow) { 1 } else {
                self.bytes.extend_from_slice(&value.to_be_bytes()[8-width..]);
                2
            }
        };
        result[..8].copy_from_slice(&status.to_le_bytes());
        if status != 2 {
            result[8..].copy_from_slice(&0x26_0000_0003u64.to_le_bytes());
        } else if width == 0 {
            result[8] = 0;
            result[9] = value as u8;
        } else {
            result[8] = marker;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn layout_limits_and_invalid_prefix() {
        let limit = isize::MAX as usize;
        assert!(UintBuffer::new(&[1, 2], 1).is_none());
        assert!(UintBuffer::new(&[], usize::MAX).is_none());
        for (cap, need, expected) in [(0,1,Some(8)),(8,9,Some(16)),
            (8,17,Some(17)),(limit/2,limit,Some(limit)),
            (limit/2+1,limit,None),(limit,limit,None),(8,limit+1,None)] {
            assert_eq!(requested_capacity(cap, need), expected);
        }
    }
    #[test]
    fn result_reuse_after_error_preserves_only_defined_success_fields() {
        let mut b = UintBuffer::new(&[], 1).unwrap();
        let mut r = [0xa5; 16];
        b.write_uint(&mut r, 256, |_, _| false);
        assert_eq!(b.bytes(), &[0xcd]);
        assert_eq!(r[0], 1);
        let error_tail = r[8..].to_vec();
        b.write_uint(&mut r, 256, |_, _| true);
        assert_eq!(&r[9..], &error_tail[1..]);
        assert_eq!(r[8], 0xcd);
        assert_eq!(r[0], 2);
        assert_eq!(b.bytes(), &[0xcd, 0xcd, 1, 0]);
        b.write_uint(&mut r, 127, |_, _| true);
        assert_eq!(&r[8..10], &[0,127]);
        assert_eq!(&r[10..], &error_tail[2..]);
    }
}
