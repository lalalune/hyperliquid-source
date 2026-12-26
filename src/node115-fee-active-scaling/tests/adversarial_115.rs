//! Node #115 boundary and adversarial tests for `node115-fee-active-scaling` (Issue #3913).
#![forbid(unsafe_code)]

use node115_fee_active_scaling::{
    Cleanup, FillAmount, Release, distribution_cleanup, fill_amount, fill_base,
};

#[test]
fn distribution_cleanup_zero_sign_bit_and_positive_counts() {
    assert_eq!(
        distribution_cleanup(0, 0x1000),
        Cleanup::Distribution { on_return: None, on_unwind: None }
    );
    // High bit only (1 << 63): suppressed on both return and unwind.
    assert_eq!(
        distribution_cleanup(1u64 << 63, 0x2000),
        Cleanup::Distribution { on_return: None, on_unwind: None }
    );
    // Negative i64 other than 1<<63: released on return, NOT on unwind.
    assert_eq!(
        distribution_cleanup((1u64 << 63) + 1, 0x3000),
        Cleanup::Distribution {
            on_return: Some(Release { address: 0x3000, bytes: 32 }),
            on_unwind: None,
        }
    );
    // Normal positive count: released on both paths with count * 32 bytes.
    assert_eq!(
        distribution_cleanup(3, 0x4000),
        Cleanup::Distribution {
            on_return: Some(Release { address: 0x4000, bytes: 96 }),
            on_unwind: Some(Release { address: 0x4000, bytes: 96 }),
        }
    );
}

#[test]
fn fill_base_proposal_low_bit_and_cap_boundary() {
    const CAP: u64 = 0x028f_5c28_f5c2_8f5c;
    assert_eq!(fill_base(777, None), 777);
    // Even tag (bit 0 clear) is ignored even when value < CAP.
    assert_eq!(fill_base(777, Some((0, 123))), 777);
    assert_eq!(fill_base(777, Some((2, 123))), 777);
    // Odd tag with value == CAP-1 overrides; value == CAP is ignored.
    assert_eq!(fill_base(777, Some((1, CAP - 1))), CAP - 1);
    assert_eq!(fill_base(777, Some((3, CAP))), 777);
    assert_eq!(fill_base(777, Some((0xff, u64::MAX))), 777);
}

#[test]
fn fill_amount_modes_and_signed_conversion_rejection() {
    // Mode 0: identity; mode 1: integer div 5.
    assert_eq!(
        fill_amount(5_000_000, 0, 99.0),
        Some(FillAmount { scaled: 5_000_000, credit: 5 })
    );
    assert_eq!(
        fill_amount(5_000_000, 1, 99.0),
        Some(FillAmount { scaled: 1_000_000, credit: 1 })
    );
    // Modes 0 and 1 do NOT fail when base > i64::MAX.
    assert_eq!(
        fill_amount(u64::MAX, 0, 0.5),
        Some(FillAmount { scaled: u64::MAX, credit: u64::MAX / 1_000_000 })
    );
    // Mode >= 2 rejects base > i64::MAX with None.
    assert_eq!(fill_amount((i64::MAX as u64) + 1, 2, 0.5), None);
    // Non-finite or negative products clamp to 0.
    assert_eq!(fill_amount(10_000_000, 2, f64::NAN), Some(FillAmount { scaled: 0, credit: 0 }));
    assert_eq!(fill_amount(10_000_000, 2, f64::INFINITY), Some(FillAmount { scaled: 0, credit: 0 }));
    assert_eq!(fill_amount(10_000_000, 2, -0.5), Some(FillAmount { scaled: 0, credit: 0 }));
    assert_eq!(fill_amount(10_000_000, 2, 0.25), Some(FillAmount { scaled: 2_500_000, credit: 2 }));
}

#[test]
fn reserve_counts_the_pending_insertion_before_comparing_half_capacity() {
    use node115_fee_active_scaling::{TableStop, UserVolume, VolumeBucketRow, VolumeTable};

    // With 16 buckets, the usable capacity is 14. Start the probe at
    // an empty bucket so it needs growth even though tombstones exist.
    for items in [6, 7] {
        let mut controls = [255u8; 32];
        let mut buckets = [0usize; 16];
        let mut rows = Vec::with_capacity(items + 1);
        controls[..14].fill(128);
        for slot in 0..items {
            controls[slot] = slot as u8;
            buckets[slot] = slot;
            rows.push(VolumeBucketRow {
                hash: ((slot as u64) << 57) | slot as u64,
                user: [slot as u8; 20],
                volume: UserVolume::default(),
            });
        }
        controls.copy_within(..16, 16);
        let mut table = VolumeTable {
            controls: &mut controls,
            buckets: &mut buckets,
            growth: 0,
            items,
            rows: &mut rows,
        };
        let result = table.resolve([99; 20], (99 << 57) | 14);
        if items == 6 {
            assert_eq!(result, Ok(6));
            assert_eq!((table.items, table.growth, table.rows.len()), (7, 7, 7));
        } else {
            // The dense path needs replacement buffers, unavailable in a fixed snapshot.
            assert_eq!(result, Err(TableStop::Rehash));
            assert_eq!((table.items, table.growth, table.rows.len()), (7, 0, 7));
        }
    }
}
