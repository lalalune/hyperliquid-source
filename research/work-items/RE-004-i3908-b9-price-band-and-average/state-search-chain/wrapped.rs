#[cfg(test)]
mod state_chain_tests {
    use super::*;
    use std::collections::VecDeque;

    fn pair(key: usize, margin: i64) -> (usize, AssetState) {
        (
            key,
            AssetState {
                leverage: Leverage::Cross(9),
                margin,
                words: [key as u64; 4],
                table: 50,
            },
        )
    }

    #[test]
    fn both_slices_and_high_bits() {
        let m = PerpMeta {
            infos: vec![],
            pad18: [0; 3],
            custom: Tables::Tree(Default::default()),
            pdi: 0,
            extra: 0,
        };
        let keys = [
            2usize,
            5,
            9,
            (1usize << 32) + 2,
            (1usize << 32) + 5,
            usize::MAX,
        ];
        for head in 0..8 {
            let mut rows = VecDeque::with_capacity(8);
            for _ in 0..head {
                rows.push_back(pair(0, 0));
            }
            rows.push_back(pair(keys[0], -1));
            for _ in 0..head {
                rows.pop_front();
            }
            for (i, &k) in keys.iter().enumerate().skip(1) {
                rows.push_back(pair(k, -1 - i as i64));
            }
            assert_eq!(rows.as_slices().0.len(), (8 - head).min(keys.len()));
            for (k, expected) in [
                (0, 0),
                (3, 1),
                (10, 3),
                (1usize << 32, 3),
                (usize::MAX - 1, 5),
            ] {
                assert_eq!(crate::smallmap::search(&rows, &k), Err(expected));
            }
            let states = SmallMap::Deque(rows);
            for (i, &k) in keys.iter().enumerate() {
                let row = asset_state_42051d0(&states, k, &m);
                assert_eq!((row.margin, row.words), (-1 - i as i64, [k as u64; 4]));
            }
            assert!(std::panic::catch_unwind(|| asset_state_42051d0(&states, 3, &m)).is_err());
        }
    }
}
