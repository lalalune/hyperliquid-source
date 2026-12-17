        use consumer::market_flags::{Flags, MarketFlags};
        use std::collections::VecDeque;
        let layout = case[226];
        let value = case[227];
        let key = 1 + index as u64;
        let mut pairs = vec![(0, 1), (3, 1), (u64::MAX, 1)];
        if value != 254 {
            pairs.insert(1, (key, value));
        }
        let flags = match layout {
            0..=4 => {
                let mut rows = VecDeque::with_capacity(5);
                rows.extend([(0, 0); 5]);
                for _ in 0..layout {
                    rows.pop_front();
                    rows.push_back((0, 0));
                }
                rows.truncate(pairs.len());
                for (slot, pair) in rows.iter_mut().zip(pairs) {
                    *slot = pair;
                }
                Flags::Ring(rows)
            }
            5 | 8 => Flags::Tree(pairs.into_iter().collect()),
            6 => Flags::Tree(Default::default()),
            7 => Flags::Ring(Default::default()),
            _ => unreachable!(),
        };
        let markets = MarketFlags {
            prefix: [0; 2],
            markets: vec![[5,1,0,0],[7,2,0,0]],
            gap: [0; 90],
            flags,
        };
