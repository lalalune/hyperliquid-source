#[cfg(test)]
mod chain_tests {
    use super::*;
    use std::collections::VecDeque;
    use std::mem::{offset_of, size_of};

    fn entry(key: u32, value: Option<u32>, tree: bool) -> (u32, Table) {
        let items = value
            .into_iter()
            .flat_map(|v| [v, 18])
            .enumerate()
            .map(|(k, max_leverage)| {
                (
                    k,
                    Tier {
                        words: [0; 3],
                        max_leverage,
                    },
                )
            });
        (
            key,
            Table {
                label: key.to_string(),
                rows: if tree {
                    SmallMap::Tree(items.collect())
                } else {
                    SmallMap::Deque(items.collect())
                },
                extra: u64::from(key),
            },
        )
    }

    #[test]
    fn selection() {
        assert_eq!(offset_of!(PerpMeta, custom), 48);
        assert_eq!(offset_of!(PerpMeta, pdi), 80);
        assert_eq!(offset_of!(PerpMeta, extra), 88);
        assert_eq!(offset_of!(Table, rows), 24);
        assert_eq!(size_of::<(u32, Table)>(), 72);
        assert_eq!(size_of::<Tiers>(), 32);
        assert_eq!(offset_of!(Tiers, by_ntl), 16);
        for tree in [false, true] {
            let mut ring = VecDeque::with_capacity(8);
            for _ in 0..6 {
                ring.push_back(entry(0, None, false));
            }
            for _ in 0..5 {
                ring.pop_front();
            }
            ring.extend([
                entry(49, Some(1), false),
                entry(50, None, true),
                entry(87, Some(263), true),
                entry(u32::MAX, Some(21), false),
            ]);
            ring.pop_front();
            assert_eq!(ring.as_slices().1.len(), 2);
            let mut m = PerpMeta {
                pad18: [0; 3],
                pdi: 1,
                extra: 91,
                custom: if tree {
                    Tables::Tree(ring.into_iter().collect())
                } else {
                    Tables::Flat(ring)
                },
                infos: vec![PerpInfo {
                    name: String::new(),
                    table: 0,
                    only_isolated: 0,
                    sz_decimals: 0,
                    pad1e: [0; 2],
                }],
            };
            let empty = SmallMap::Deque(Default::default());
            for mode in [0, 1, 2] {
                m.infos[0].only_isolated = mode;
                for (id, expected) in (0..50)
                    .map(|id| (id, if id == 0 { 3 } else { id.min(20) }))
                    .chain([(50, 3), (87, 7), (u32::MAX, 20)])
                {
                    m.infos[0].table = id;
                    let view = tiers(&m, id);
                    assert_eq!(view.extra, if id < 50 { 91 } else { id.into() });
                    assert_eq!(
                        view.label,
                        if id < 50 {
                            String::new()
                        } else {
                            id.to_string()
                        }
                    );
                    let state = asset_state_42051d0(&empty, 10000, &m);
                    assert_eq!(state.table, id);
                    match state.leverage {
                        Leverage::Cross(v) => assert_eq!((mode, v), (0, expected)),
                        Leverage::Isolated(v, cash) => {
                            assert_ne!(mode, 0);
                            assert_eq!((v, cash), (expected, 0));
                        }
                    }
                }
                m.infos[0].table = 86;
                assert!(
                    std::panic::catch_unwind(|| asset_state_42051d0(&empty, 10000, &m)).is_err()
                );
            }
        }
    }
}
