use node115_risk_oracle_scaled_value::{stage_cap, AssetRow, SmallMap, ValueBook};
use std::collections::BTreeMap;

fn main() {
    let book = ValueBook {
        head: [0; 0xf0],
        values: SmallMap::Large(BTreeMap::new()),
        mid: [0; 0x38],
        rows: (0..68)
            .map(|_| AssetRow {
                f00: [0; 4],
                factor: 1,
                f28: [0; 7],
            })
            .collect(),
    };
    let mut counts = [0; 2];
    for n in 0..=32u64 {
        let rows: Vec<_> = (1..=n)
            .map(|i| (2 * i, (i % 2 == 0).then_some(2_000_000 + i)))
            .collect();
        for reverse in [false, true] {
            let mut tree = BTreeMap::new();
            for j in 0..rows.len() {
                let (k, v) = rows[if reverse { rows.len() - j - 1 } else { j }];
                tree.insert(k, v);
            }
            for key in 1..=2 * n + 1 {
                for cap in [None, Some(1_000_000)] {
                    let mut expected = rows.clone();
                    let index = (key / 2) as usize;
                    let old = if key % 2 == 0 {
                        Some(std::mem::replace(&mut expected[index - 1].1, cap))
                    } else {
                        expected.insert(index, (key, cap));
                        None
                    };
                    let mut changes = SmallMap::Large(tree.clone());
                    assert_eq!(stage_cap(&book, &mut changes, key, cap), Ok(old));
                    match changes {
                        SmallMap::Small(ring) => {
                            assert!(n < 32);
                            assert!(ring.into_iter().eq(expected));
                            counts[0] += 1;
                        }
                        SmallMap::Large(t) => {
                            assert_eq!(n, 32);
                            assert!(t.into_iter().eq(expected));
                            counts[1] += 1;
                        }
                    }
                }
            }
        }
    }
    println!(
        "starting tree sizes 0..32 both build orders vacant and occupied: demoted={} retained={}",
        counts[0], counts[1]
    );
}
