#![forbid(unsafe_code)]

// Share the independently authored model of the default-leverage call.
// Export the table boundary so that this call remains interposable.
#[allow(dead_code)]
#[path = "../RE-004-i3908-perp-and-spot-meta-wave2/assets_wave2.rs"]
mod assets;
pub use assets::{margin_table_tier_lookup, Leverage, Map, PerpMeta};

#[derive(Clone, Copy)]
pub struct Position {
    pub mode: Leverage,
    pub size: i64,
    pub table: u32,
    pub fields: [u64; 4],
}

impl Position {
    fn empty(mode: Leverage) -> Self {
        Self {
            mode,
            size: 0,
            table: 0,
            fields: [0; 4],
        }
    }

    fn reset(&mut self, table: u32) {
        self.size = 0;
        self.table = table;
        self.fields = [0; 4];
    }
}

pub fn find(map: &Map<usize, Position>, asset: usize, state: &PerpMeta) -> Position {
    map.get(&asset).copied().unwrap_or_else(|| {
        let mut value = Position::empty(assets::perp_default_leverage_420adb0(asset, state));
        let info = if asset / 10_000 == state.pdi {
            state.universe.get(asset % 10_000)
        } else {
            None
        };
        value.reset(info.unwrap().margin_table_id);
        value
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use assets::{MarginMode, PerpAssetInfo};
    use std::collections::VecDeque;

    fn context() -> PerpMeta {
        let row = |margin_mode, margin_table_id| PerpAssetInfo {
            pad00: [0; 24],
            margin_table_id,
            margin_mode,
            sz_decimals: 0,
            pad1e: [0; 2],
        };
        PerpMeta {
            universe: vec![
                row(MarginMode::Normal, 0x1234),
                row(MarginMode::NoCross, 1),
                row(MarginMode::StrictIsolated, u32::MAX),
            ],
            pad18: [0; 3],
            margin_tables: Map::Small(VecDeque::new()),
            pdi: 1,
            default_deduction: 0,
        }
    }

    #[test]
    fn layout() {
        use std::mem::{offset_of, size_of};
        assert_eq!(size_of::<Position>(), 64);
        assert_eq!(size_of::<(usize, Position)>(), 72);
        assert_eq!(offset_of!(Position, mode), 0);
        assert_eq!(offset_of!(Position, size), 16);
        assert_eq!(offset_of!(Position, fields), 24);
        assert_eq!(offset_of!(Position, table), 56);
        assert_eq!(offset_of!(PerpMeta, pdi), 80);
    }

    #[test]
    fn hits_skip_metadata() {
        let state = context();
        let mut q = VecDeque::with_capacity(64);
        for i in 0..64 {
            q.push_back((i, Position::empty(Leverage::Cross(1))));
        }
        for i in 64..108 {
            q.pop_front();
            q.push_back((
                i,
                Position {
                    mode: Leverage::Isolated {
                        leverage: 12,
                        raw_usd: -5,
                    },
                    size: -9,
                    fields: [1, i as u64, 3, 4],
                    table: 17,
                },
            ));
        }
        assert!(!q.as_slices().1.is_empty());
        for m in [Map::Large(q.iter().copied().collect()), Map::Small(q)] {
            for key in 64..108 {
                let p = find(&m, key, &state);
                assert_eq!((p.size, p.fields, p.table), (-9, [1, key as u64, 3, 4], 17));
                assert!(matches!(
                    p.mode,
                    Leverage::Isolated {
                        leverage: 12,
                        raw_usd: -5
                    }
                ));
            }
            assert_eq!(find(&m, 44, &state).table, 0);
            assert_eq!(find(&m, 10_000, &state).table, 0x1234);
        }
    }

    #[test]
    fn misses_and_bounds() {
        let state = context();
        for m in [
            Map::Large(Default::default()),
            Map::Small(Default::default()),
        ] {
            for (i, table) in [0x1234, 1, u32::MAX].into_iter().enumerate() {
                let p = find(&m, 10_000 + i, &state);
                assert_eq!((p.size, p.fields, p.table), (0, [0; 4], table));
                // The imported table stub supplies no tiers.
                assert!(matches!(
                    (i, p.mode),
                    (0, Leverage::Cross(3))
                        | (
                            1 | 2,
                            Leverage::Isolated {
                                leverage: 3,
                                raw_usd: 0
                            }
                        )
                ));
            }
            for k in [0, 9999, 10_003, 19_999, 20_000, usize::MAX] {
                assert!(std::panic::catch_unwind(|| find(&m, k, &state)).is_err());
            }
        }
    }
}
