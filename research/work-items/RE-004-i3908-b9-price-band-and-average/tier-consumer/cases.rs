#[cfg(test)]
mod joined {
    use super::*;
    use crate::storage::{Table as Storage, BUILTINS};
    use crate::tiers::Value;
    use std::collections::VecDeque;
    use std::num::NonZeroU8;

    #[test]
    fn all_sources() {
        assert_eq!(std::mem::size_of::<Storage>(), 32);
        assert_eq!(std::mem::size_of::<(u64, Value)>(), 40);
        let empty = SmallMap::Deque(VecDeque::new());
        let mut meta = PerpMeta {
            infos: vec![PerpInfo {
                name: String::new(),
                table: 0,
                only_isolated: 0,
                sz_decimals: 0,
                pad1e: [0; 2],
            }],
            custom: Tables::Tree(Default::default()),
            pdi: 0,
            extra: 0,
            pad18: [0; 3],
        };
        for tree in [false, true] {
            let mut obs = Vec::new();
            for id in 0..=304u32 {
                // Shadow each built-in with an intentionally different custom row.
                let leverage = if id < 50 { 19 } else { (id - 49) as u8 };
                let make = |v| Value {
                    leverage: NonZeroU8::new(v).unwrap(),
                    upper: None,
                    deduction: 0,
                };
                let rows = [(0, make(leverage)), (1, make(1))];
                let storage = if tree {
                    Storage::Large(rows.into_iter().collect())
                } else {
                    Storage::Small(rows.into())
                };
                meta.custom = Tables::Tree(
                    [(
                        id,
                        Table {
                            label: "custom".into(),
                            rows: storage,
                            extra: 7,
                        },
                    )]
                    .into(),
                );
                meta.infos[0].table = id;
                let selected = tiers(&meta, id);
                assert_eq!(
                    std::ptr::eq(selected.by_ntl, &BUILTINS[(id % 256) as usize]),
                    id < 50
                );
                let state = asset_state_42051d0(&empty, 0, &meta);
                assert_eq!(state.table, id);
                let Leverage::Cross(v) = state.leverage else {
                    panic!()
                };
                obs.push(v);
            }
            println!("selected {tree} {obs:?}");
        }
    }
}
