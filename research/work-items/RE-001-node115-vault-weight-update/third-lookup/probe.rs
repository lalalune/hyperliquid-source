use std::collections::VecDeque;
use std::io::{self, BufRead};
use std::sync::OnceLock;
use weights::amount::{AmountStore, ThirdIndex, ThirdValue};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut args = line.split_whitespace().map(|s| s.parse::<usize>().unwrap());
        let [cap, head, n, pos, query, cold] = std::array::from_fn(|_| args.next().unwrap());
        let key = |i| {
            let mut a = [0x80; 20];
            a[pos] = (104 + i) as u8;
            a
        };
        let rows = (1..=n).map(|i| {
            let value = ThirdValue {
                field_20: i as u64,
                store: AmountStore::Tree([(0, [i as u64; 4])].into()),
                ..ThirdValue::default()
            };
            (key(2 * i), value)
        });
        let index = if cap == 0 {
            ThirdIndex::Tree(rows.collect())
        } else {
            let mut ring = VecDeque::with_capacity(cap);
            for _ in 0..head {
                ring.push_back((key(0), ThirdValue::default()));
                ring.pop_front();
            }
            ring.extend(rows);
            assert_eq!(ring.as_slices().0.len(), n.min(cap - head));
            ThirdIndex::Ring(ring)
        };
        let fallback = OnceLock::new();
        if cold == 0 {
            fallback.get_or_init(ThirdValue::default);
        }
        for _ in 0..2 {
            let before = fallback.get().is_some();
            let value = index.lookup(&key(query), &fallback);
            let init = !before && fallback.get().is_some();
            let extra = value.store.extra(|_| (0, 100));
            println!("{} {} {}", value.field_20, init as u8, extra);
        }
    }
}
