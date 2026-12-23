use node115_risk_oracle_scaled_value::{stage_cap, AssetRow, SmallMap, ValueBook};

fn main() {
    let book = ValueBook {
        head: [0; 0xf0],
        values: SmallMap::Large(Default::default()),
        mid: [0; 0x38],
        rows: (0..144)
            .map(|_| AssetRow {
                f00: [0; 4],
                factor: 1,
                f28: [0; 7],
            })
            .collect(),
    };
    for key in 1..=143 {
        for old in [false, true] {
            for cap in [None, Some(1000000)] {
                let mut changes = SmallMap::Large(
                    (1..=143)
                        .map(|i| {
                            let present = if i == key { old } else { i % 2 == 1 };
                            (i, present.then_some(2000000 + i))
                        })
                        .collect(),
                );
                let prior = stage_cap(&book, &mut changes, key, cap).unwrap().unwrap();
                let SmallMap::Large(tree) = changes else {
                    panic!()
                };
                print!(
                    "{key} {} {} {}",
                    old as u8,
                    cap.is_some() as u8,
                    prior.unwrap_or(0)
                );
                for (k, v) in tree {
                    print!(" {k}:{}", v.unwrap_or(0));
                }
                println!();
            }
        }
    }
}
