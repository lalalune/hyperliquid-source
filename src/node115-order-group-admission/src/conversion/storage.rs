//! Logical ownership of the three native descriptors in #115 0x59316a0.
//! Pointer words are opaque. No native allocation, reads or frees occur.
use super::ProjectionError;

pub trait Heap {
    /// Supply the new pointer word or zero for allocator failure.
    fn malloc(&mut self, bytes: u64) -> u64;
    fn realloc(&mut self, pointer: u64, bytes: u64) -> u64;
    fn sdallocx(&mut self, pointer: u64, bytes: u64);
}

/// Replay a known prepared descriptor or derive it from the visited rows.
/// Tracking requires valid native input descriptors, including their capacity
/// and pointer words. Payloads remain in ordinary Rust-owned storage.
pub enum Storage<'a> {
    Fixed([u64; 2]),
    Track(&'a mut dyn Heap),
}

impl From<[u64; 2]> for Storage<'_> {
    fn from(words: [u64; 2]) -> Self {
        Self::Fixed(words)
    }
}

pub(super) struct Buffers<'a> {
    pub descriptor: [u64; 2],
    heap: Option<&'a mut dyn Heap>,
}

impl<'a> Buffers<'a> {
    pub fn new(storage: Storage<'a>) -> Self {
        let (descriptor, heap) = match storage {
            Storage::Fixed(words) => (words, None),
            Storage::Track(heap) => ([0, 8], Some(heap)),
        };
        Self { descriptor, heap }
    }

    // 0x5931903 runs after a successful conversion, before the row copy.
    pub fn reserve(&mut self, len: usize) -> Result<(), ProjectionError> {
        let Some(heap) = &mut self.heap else {
            return Ok(());
        };
        let [capacity, pointer] = self.descriptor;
        if len as u64 != capacity {
            return Ok(());
        }
        // 0x5962af0 doubles, then 0x5963650 checks size and alignment.
        let next = capacity
            .checked_mul(2)
            .ok_or(ProjectionError::CapacityOverflow)?
            .max(4);
        let bytes = next
            .checked_mul(72)
            .filter(|&n| n <= (1 << 63) - 8)
            .ok_or(ProjectionError::CapacityOverflow)?;
        let new_pointer = if capacity == 0 {
            heap.malloc(bytes)
        } else {
            heap.realloc(pointer, bytes)
        };
        if new_pointer == 0 {
            return Err(ProjectionError::AllocationFailed { bytes });
        }
        self.descriptor = [next, new_pointer];
        Ok(())
    }

    pub fn release_input(&mut self, input: &[u8; 88]) {
        self.release(&input[..16], 56);
    }

    pub fn reject(&mut self, input: &[u8; 88]) {
        let [capacity, pointer] = self.descriptor;
        if let Some(heap) = &mut self.heap {
            if capacity != 0 {
                heap.sdallocx(pointer, capacity * 72);
            }
        }
        self.release(&input[24..40], 32);
    }

    fn release(&mut self, descriptor: &[u8], stride: u64) {
        if let Some(heap) = &mut self.heap {
            let capacity = i64::from_le_bytes(descriptor[..8].try_into().unwrap());
            if capacity > 0 {
                let pointer = u64::from_le_bytes(descriptor[8..].try_into().unwrap());
                heap.sdallocx(pointer, capacity as u64 * stride);
            }
        }
    }
}

#[test]
fn growth_rejects_oversize_before_allocator_call() {
    struct Unreachable;
    impl Heap for Unreachable {
        fn malloc(&mut self, _: u64) -> u64 {
            unreachable!()
        }
        fn realloc(&mut self, _: u64, _: u64) -> u64 {
            unreachable!()
        }
        fn sdallocx(&mut self, _: u64, _: u64) {
            unreachable!()
        }
    }
    // 2^56 rows still fit. Doubling exceeds isize::MAX at stride 72,
    // even though the product fits in an unsigned machine word.
    let descriptor = [1 << 56, 0x1000];
    let mut heap = Unreachable;
    let mut buffers = Buffers {
        descriptor,
        heap: Some(&mut heap),
    };
    assert_eq!(
        buffers.reserve(1 << 56),
        Err(ProjectionError::CapacityOverflow)
    );
    assert_eq!(buffers.descriptor, descriptor);
}

#[test]
fn growth_rejects_high_bit_capacity_without_wrapping_shrink() {
    struct RecordingHeap {
        calls: usize,
    }
    impl Heap for RecordingHeap {
        fn malloc(&mut self, _: u64) -> u64 {
            self.calls += 1;
            0x2000
        }
        fn realloc(&mut self, _: u64, _: u64) -> u64 {
            self.calls += 1;
            0x2000
        }
        fn sdallocx(&mut self, _: u64, _: u64) {
            self.calls += 1;
        }
    }
    for capacity in [1u64 << 63, (1u64 << 63) + 1, (1u64 << 63) + 10] {
        let descriptor = [capacity, 0x1000];
        let mut heap = RecordingHeap { calls: 0 };
        let mut buffers = Buffers {
            descriptor,
            heap: Some(&mut heap),
        };
        assert_eq!(
            buffers.reserve(capacity as usize),
            Err(ProjectionError::CapacityOverflow)
        );
        assert_eq!(buffers.descriptor, descriptor);
        assert_eq!(heap.calls, 0);
    }
}
