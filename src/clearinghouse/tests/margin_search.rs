//! Flat margin-table ID search, #115 0x4556c50..0x4556d6b.
use clearinghouse::margin_resolver::{lookup, StoredTable};
use clearinghouse::margin_tiers::TierStorage;
use std::collections::VecDeque;

fn entry(id: u32) -> (u32, StoredTable) {
    (
        id,
        StoredTable {
            name: id.to_string(),
            tiers: TierStorage::Flat(VecDeque::new()),
            metadata: u64::from(id),
        },
    )
}

#[test]
fn logical_indices_on_both_sides_of_every_wrap() {
    // At 0x4556c91 equality with the first wrapped key returns the length
    // of the first slice. Misses on either side retain the insertion index.
    let ids = [50, 52, 200, 0x7fff_ffff, 0x8000_0000, u32::MAX - 1];
    let rows = VecDeque::new();
    assert_eq!(lookup(&rows, &50), Err(0));
    for split in 1..=ids.len() {
        // Leave the head at zero for each construction, then back up by split.
        let mut rows = VecDeque::with_capacity(ids.len());
        for id in ids[..split].iter().rev() {
            rows.push_front(entry(*id));
        }
        rows.extend(ids[split..].iter().copied().map(entry));
        assert_eq!(rows.as_slices().0.len(), split);
        for (index, id) in ids.iter().enumerate() {
            assert_eq!(lookup(&rows, id), Ok(index));
        }
        for (id, insertion) in [
            (0, 0),
            (51, 1),
            (199, 2),
            (201, 3),
            (0x8000_0001, 5),
            (u32::MAX, 6),
        ] {
            assert_eq!(lookup(&rows, &id), Err(insertion));
        }
    }
}
