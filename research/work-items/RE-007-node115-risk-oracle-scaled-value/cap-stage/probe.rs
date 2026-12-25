use node115_risk_oracle_scaled_value::{stage_cap, AssetRow, SmallMap, ValueBook};
fn main() {
    let book = ValueBook {
        head: [0; 0xf0],
        values: SmallMap::Large(Default::default()),
        mid: [0; 0x38],
        rows: (0..140)
            .map(|_| AssetRow {
                f00: [0; 4],
                factor: 1,
                f28: [0; 7],
            })
            .collect(),
    };
    for (large, n) in [(false, 63u64), (false, 64), (true, 31), (true, 32)] {
        for key in [2, 22, 44, n * 2, 25] {
            for cap in [None, Some(999999), Some(1000000)] {
                let rows = (1..=n).map(|i| (2 * i, (i != 11).then_some(2000000 + i)));
                let mut map = if large {
                    SmallMap::Large(rows.collect())
                } else {
                    SmallMap::Small(rows.collect())
                };
                let old = stage_cap(&book, &mut map, key, cap);
                let (kind, actual): (_, Vec<_>) = match map {
                    SmallMap::Large(t) => ("tree", t.into_iter().collect()),
                    SmallMap::Small(r) => ("ring", r.into_iter().collect()),
                };
                println!("{kind} {old:?} {actual:?}");
            }
        }
    }
}
