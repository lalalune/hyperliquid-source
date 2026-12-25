use node115_risk_oracle_scaled_value::{stage_cap, AssetRow, SmallMap, ValueBook};
use std::collections::VecDeque;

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
    for n in [3, 10, 63] {
        for head in [0, 1, 32, 60, 69] {
            for at in [0, n / 2, n / 2 + 1, n] {
                for cap in [None, Some(1000000)] {
                    let mut r = VecDeque::with_capacity(70);
                    r.resize(head + 1, (0, None));
                    let base = r.as_slices().0.as_ptr() as usize;
                    for _ in 0..head {
                        r.pop_front();
                    }
                    r[0] = (2, Some(2000001));
                    r.extend((2..=n).map(|i| (2 * i as u64, Some(2000000 + i as u64))));
                    let mut changes = SmallMap::Small(r);
                    assert_eq!(
                        stage_cap(&book, &mut changes, 2 * at as u64 + 1, cap),
                        Ok(None)
                    );
                    let SmallMap::Small(r) = changes else {
                        panic!()
                    };
                    let pos = (r.as_slices().0.as_ptr() as usize - base) / 24;
                    print!(
                        "{} {} {} {} {} {}",
                        n,
                        head,
                        at,
                        cap.is_some() as u8,
                        pos,
                        r.len()
                    );
                    for (k, v) in r {
                        print!(" {}:{}", k, v.unwrap_or(0));
                    }
                    println!();
                }
            }
        }
    }
}
