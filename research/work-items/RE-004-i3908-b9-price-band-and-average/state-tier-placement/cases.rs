#[cfg(test)]
mod placement_tests {
    use super::*;

    #[test]
    fn tier_and_mode() {
        for tree in [false, true] {
            for mode in [0, 1, 2] {
                for (raw, value) in [
                    (None, 3),
                    (Some(0), 0),
                    (Some(19), 19),
                    (Some(20), 20),
                    (Some(21), 20),
                    (Some(256), 0),
                    (Some(263), 7),
                    (Some(u32::MAX), 20),
                ] {
                    let rows = raw.into_iter().enumerate().map(|(k, max_leverage)| {
                        (
                            k,
                            Tier {
                                words: [0; 3],
                                max_leverage,
                            },
                        )
                    });
                    let meta = PerpMeta {
                        pdi: 1,
                        pad18: [0; 7],
                        infos: vec![PerpInfo {
                            name: String::new(),
                            table: 57,
                            only_isolated: mode,
                            sz_decimals: 2,
                            pad1e: [0; 2],
                        }],
                        tiers: if tree {
                            SmallMap::Tree(rows.collect())
                        } else {
                            SmallMap::Deque(rows.collect())
                        },
                    };
                    let empty = SmallMap::Deque(Default::default());
                    let mut row = asset_state_42051d0(&empty, 10000, &meta);
                    assert_eq!((row.margin, row.words, row.table), (0, [0; 4], 57));
                    match row.leverage {
                        Leverage::Cross(v) => assert_eq!((mode, v), (0, value)),
                        Leverage::Isolated(v, cash) => {
                            assert_ne!(mode, 0);
                            assert_eq!((v, cash), (value, 0));
                        }
                    }
                    row.margin = -17;
                    let found = SmallMap::Tree([(9999, row)].into());
                    assert_eq!(asset_state_42051d0(&found, 9999, &meta).margin, -17);
                    assert!(std::panic::catch_unwind(|| {
                        asset_state_42051d0(&empty, 9999, &meta)
                    })
                    .is_err());
                }
            }
        }
    }
}
