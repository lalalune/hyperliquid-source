//! In-place rehash unwind at #115 0x5be1020, separate from normal journal replay.
//! The controls include the 16 replicated bytes following the primary buckets.
#[path = "compact.rs"]
mod compact;
#[path = "release.rs"]
pub mod release;
#[path = "reserve.rs"]
pub mod reserve;

pub struct Guard<'a> {
    pub controls: &'a mut [u8],
    pub items: usize,
    pub growth_left: usize,
}

/// The outer destructor sees the bucket distance below the control base,
/// controls after both clears, and the count before the decrement.
pub enum Table<'a> {
    Slots,
    Addresses(&'a mut dyn FnMut(usize, &[u8], usize)),
}

impl Guard<'_> {
    /// Both transient reserve callers supply a 64-byte stride. The callback
    /// must return normally. This models memory effects without freeing memory.
    pub fn unwind(&mut self, table: Table<'_>) {
        let buckets = self.controls.len().checked_sub(16).expect("control suffix");
        assert!(buckets.is_power_of_two());
        let mask = buckets - 1;
        if let Table::Addresses(drop_bucket) = table {
            for index in 0..buckets {
                if self.controls[index] == 0x80 {
                    self.controls[index] = 0xff;
                    self.controls[(index.wrapping_sub(16) & mask) + 16] = 0xff;
                    drop_bucket((index + 1).wrapping_mul(64), self.controls, self.items);
                    self.items = self.items.wrapping_sub(1);
                }
            }
        }
        self.recount(mask);
    }

    fn recount(&mut self, mask: usize) {
        let buckets = mask + 1;
        let capacity = if mask < 8 {
            mask
        } else {
            buckets - buckets / 8
        };
        self.growth_left = capacity.wrapping_sub(self.items);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_signed_overflow_of_zero_minus_control_triggers_drop() {
        for byte in 0..=255u8 {
            let mut controls = [0xff; 48];
            controls[0] = byte;
            controls[32] = byte;
            let mut guard = Guard {
                controls: &mut controls,
                items: 1,
                growth_left: 0,
            };
            let mut calls = 0;
            guard.unwind(Table::Addresses(&mut |distance, ctrl, count| {
                assert_eq!((distance, ctrl[0], ctrl[32], count), (64, 255, 255, 1));
                calls += 1;
            }));
            let overflow = 0i8.overflowing_sub(byte as i8).1;
            assert_eq!(calls, usize::from(overflow));
            assert_eq!((guard.items, guard.growth_left), (1 - calls, 27 + calls));
            assert_eq!(guard.controls[0], if overflow { 255 } else { byte });
        }
    }

    #[test]
    fn null_drop_recounts_growth_without_scanning_deleted_tags() {
        for (buckets, capacity) in [(4, 3), (8, 7), (16, 14), (32, 28), (64, 56)] {
            let mut controls = [0xff; 80];
            controls[0] = 128;
            let mut guard = Guard {
                controls: &mut controls[..buckets + 16],
                items: 2,
                growth_left: 0,
            };
            guard.unwind(Table::Slots);
            assert_eq!(
                (guard.controls[0], guard.items, guard.growth_left),
                (128, 2, capacity - 2)
            );
        }
    }

    #[test]
    fn reverse_bucket_offsets_and_wrapping_mirror_indices() {
        for buckets in [4, 8, 16, 32, 64] {
            let mut controls = [255; 80];
            let mut expected = controls;
            for index in [1, buckets - 1] {
                controls[index] = 128;
                if index < 16 {
                    controls[index + buckets.max(16)] = 128;
                }
            }
            let mut guard = Guard {
                controls: &mut controls[..buckets + 16],
                items: 3,
                growth_left: 0,
            };
            let mut next = [1, buckets - 1].into_iter();
            guard.unwind(Table::Addresses(&mut |offset, ctrl, count| {
                let index = next.next().unwrap();
                assert_eq!(offset, 64 * (index + 1));
                assert_eq!(count, 2 + next.len());
                assert_eq!(ctrl[index], 255);
                if index < 16 {
                    assert_eq!(ctrl[index + buckets.max(16)], 255);
                }
            }));
            assert_eq!(guard.items, 1);
            assert_eq!(guard.controls, &mut expected[..buckets + 16]);
        }
    }
}
