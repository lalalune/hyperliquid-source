//! MIT. Compile and test locally constructed Rust objects only.
#[path = "../../../src/clearinghouse/src/margin_tiers.rs"]
pub mod margin_tiers;

#[no_mangle]
pub fn recovered_lookup<'a>(
    t: &margin_tiers::TierTable<'a>,
    leverage: u32,
) -> Option<&'a margin_tiers::TierRow> {
    t.tier_for_leverage(leverage)
}

#[cfg(test)]
mod tests {
    use super::margin_tiers::*;
    use std::collections::{BTreeMap, VecDeque};
    use std::num::NonZeroU8;
    fn row(key: u64, leverage: u8) -> (u64, TierRow) {
        (
            key,
            TierRow {
                prefix: [key, !key],
                deduction: key.wrapping_mul(19),
                leverage: NonZeroU8::new(leverage).unwrap(),
            },
        )
    }
    fn check(rows: &TierStorage, request: u32) {
        let mut expected = None;
        // Independent forward fold chooses the last eligible stored value.
        for (_, value) in rows.entries() {
            if u32::from(value.leverage.get()) >= request {
                expected = Some(value);
            }
        }
        let table = TierTable {
            prefix: [0; 2],
            tiers: rows,
        };
        let got = table.tier_for_leverage(request);
        assert_eq!(got, expected);
        if let (Some(a), Some(b)) = (got, expected) {
            assert!(std::ptr::eq(a, b), "must borrow the stored row");
        }
    }
    #[test]
    fn all_byte_thresholds_and_full_width_requests() {
        for n in [0, 1, 3, 11, 12, 64, 256, 1024] {
            let flat = TierStorage::Flat((0..n).map(|k| row(k, (k % 255 + 1) as u8)).collect());
            let tree = TierStorage::Tree((0..n).map(|k| row(k, (k % 255 + 1) as u8)).collect());
            for request in (0..=257).chain([u32::MAX, 0x10001, 0x80000000]) {
                check(&flat, request);
                check(&tree, request);
            }
        }
    }
    #[test]
    fn every_ring_head_and_seam() {
        for n in [1usize, 3, 12, 65] {
            for head in 0..n {
                let mut ring = VecDeque::with_capacity(n);
                let capacity = ring.capacity();
                for k in 0..capacity {
                    ring.push_back(row(k as u64, 1));
                }
                for _ in 0..head {
                    let x = ring.pop_front().unwrap();
                    ring.push_back(x);
                }
                // Reassign in logical order while preserving the ring's head.
                for (k, entry) in ring.iter_mut().enumerate() {
                    *entry = row(k as u64, (1 + k % 255) as u8);
                }
                let rows = TierStorage::Flat(ring);
                for request in [0, 1, 2, n as u32, n as u32 + 1, 255, 256, u32::MAX] {
                    check(&rows, request);
                }
            }
        }
    }
    #[test]
    fn equality_last_eligible_and_no_caller_fallback() {
        for tree in [false, true] {
            let pairs = [(0, 50), (10, 20), (u64::MAX, 5)];
            let rows = if tree {
                TierStorage::Tree(
                    pairs
                        .into_iter()
                        .map(|(k, l)| row(k, l))
                        .collect::<BTreeMap<_, _>>(),
                )
            } else {
                TierStorage::Flat(pairs.into_iter().map(|(k, l)| row(k, l)).collect())
            };
            let t = TierTable {
                prefix: [0; 2],
                tiers: &rows,
            };
            for (q, want) in [
                (0, Some(u64::MAX)),
                (5, Some(u64::MAX)),
                (6, Some(10)),
                (20, Some(10)),
                (21, Some(0)),
                (50, Some(0)),
                (51, None),
                (256, None),
            ] {
                assert_eq!(t.tier_for_leverage(q).map(|r| r.prefix[0]), want);
            }
        }
    }
}
