//! Regression: a `GrowRows` stop from `VolumeTable::resolve` must not
//! publish a phantom control/bucket/items entry with no row behind it.
#![forbid(unsafe_code)]

use node115_fee_active_scaling::{TableStop, VolumeBucketRow, VolumeTable};

#[test]
fn grow_rows_rejection_is_atomic_and_retryable() {
    let mut controls = [255u8; 32];
    let mut buckets = [0usize; 16];
    // No spare row capacity: the first miss must stop with GrowRows.
    let mut rows: Vec<VolumeBucketRow> = Vec::new();
    let mut table = VolumeTable {
        controls: &mut controls,
        buckets: &mut buckets,
        growth: 14,
        items: 0,
        rows: &mut rows,
    };
    assert_eq!(
        table.resolve([100; 20], 100u64 << 57),
        Err(TableStop::GrowRows)
    );
    // Nothing was published: no tag, no bucket entry, items/growth intact.
    assert_eq!((table.items, table.growth, table.rows.len()), (0, 14, 0));
    assert!(table.controls.iter().all(|&c| c == 255));
    assert!(table.buckets.iter().all(|&b| b == 0));

    // After growing row storage the same resolve succeeds (before the
    // fix it hit the phantom tag and stopped with ProbeBounds(0)).
    table.rows.reserve(1);
    assert_eq!(table.resolve([100; 20], 100u64 << 57), Ok(0));
    assert_eq!((table.items, table.rows.len()), (1, 1));
    assert_eq!(table.resolve([100; 20], 100u64 << 57), Ok(0));
    assert_eq!(table.items, 1);
}
