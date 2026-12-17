//! Logical entry behavior at #115 0x3f17df0 and the store at 0x4202f37.
use crate::l1_map::L1Map;
use crate::margin_table::{LeverageChange, MarginTable};

impl L1Map<u32, LeverageChange> {
    /// Use one cache per candidate and stable resolver. Ring keys must be sorted
    /// and unique. Representation changes in the entry producer are out of scope.
    pub fn apply_if_higher<'a>(
        &mut self,
        current_id: &mut u32,
        replacement_id: u32,
        candidate: &MarginTable<'a>,
        resolve: impl FnOnce(u32) -> MarginTable<'a>,
    ) {
        let key = *current_id;
        let compare = || candidate.compare_leverage(&resolve(key));
        let change = match self {
            Self::Tree(rows) => *rows.entry(key).or_insert_with(compare),
            Self::Ring(rows) => match rows.binary_search_by_key(&key, |row| row.0) {
                Ok(index) => rows[index].1,
                Err(index) => {
                    rows.insert(index, (key, compare()));
                    rows[index].1
                }
            },
        };
        if change == LeverageChange::Higher {
            *current_id = replacement_id;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::margin_table::Tier;
    use std::collections::VecDeque;

    fn tiers(rows: &[(u64, u8)]) -> L1Map<u64, Tier> {
        L1Map::Ring(
            rows.iter()
                .map(|&(key, limit)| {
                    (
                        key,
                        Tier {
                            prefix: [0; 2],
                            maintenance_deduction: 0,
                            max_leverage: limit.try_into().unwrap(),
                        },
                    )
                })
                .collect(),
        )
    }

    fn table(tiers: &L1Map<u64, Tier>) -> MarginTable<'_> {
        MarginTable {
            description: "",
            tiers,
        }
    }

    #[test]
    fn cache_by_original_id_and_only_replace_for_one() {
        use LeverageChange::*;
        let candidate = tiers(&[(0, 20), (100, 10)]);
        let mut ring = VecDeque::with_capacity(4);
        ring.extend([(0, Higher), (1, Higher), (2, Higher), (10, NeverHigher)]);
        ring.drain(..3);
        ring.push_back((30, NeverHigher));
        assert!(!ring.as_slices().1.is_empty());
        for mut cache in [L1Map::Ring(ring), L1Map::Tree(Default::default())] {
            for (key, rows, expected, after) in [
                (20, [(0, 20), (99, 10)], Higher, 42),
                (0, [(0, 20), (100, 10)], NeverHigher, 0),
                (u32::MAX, [(0, 19), (101, 10)], Mixed, u32::MAX),
            ] {
                let original = tiers(&rows);
                let mut id = key;
                cache.apply_if_higher(&mut id, 42, &table(&candidate), |received| {
                    assert_eq!(received, key);
                    table(&original)
                });
                assert_eq!(id, after);
                let mut repeated = key;
                cache.apply_if_higher(&mut repeated, 42, &table(&candidate), |_| {
                    panic!("cache hit")
                });
                assert_eq!(repeated, after);
                assert_eq!(cache.range(key..=key).next(), Some((&key, &expected)));
            }
        }
    }

    #[test]
    fn uncovered_tier_does_not_publish_result() {
        let candidate = tiers(&[(0, 1)]);
        let empty = tiers(&[]);
        for mut cache in [
            L1Map::Ring(Default::default()),
            L1Map::Tree(Default::default()),
        ] {
            let mut id = 7;
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                cache.apply_if_higher(&mut id, 42, &table(&candidate), |_| table(&empty));
            }));
            assert!(result.is_err());
            assert_eq!(id, 7);
            assert_eq!(cache.iter().count(), 0);
        }
    }
}
