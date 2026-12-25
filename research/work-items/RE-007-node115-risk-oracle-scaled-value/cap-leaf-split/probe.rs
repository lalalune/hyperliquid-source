use node115_risk_oracle_scaled_value::{stage_cap, AssetRow, SmallMap, ValueBook};

fn main() {
    let book = ValueBook {
        head: [0; 0xf0],
        values: SmallMap::Large(Default::default()),
        mid: [0; 0x38],
        rows: (0..300)
            .map(|_| AssetRow {
                f00: [0; 4],
                factor: 1,
                f28: [0; 7],
            })
            .collect(),
    };
    let count: u64 = std::env::args().nth(1).unwrap().parse().unwrap();
    for rank in 0..=count {
        for cap in [None, Some(1000000)] {
            let mut changes = SmallMap::Large(
                (1..=count)
                    .map(|i| (2 * i, (i % 3 != 0).then_some(2000000 + i)))
                    .collect(),
            );
            assert_eq!(stage_cap(&book, &mut changes, rank * 2 + 1, cap), Ok(None));
            let SmallMap::Large(tree) = changes else {
                panic!()
            };
            print!("{} {}", rank, cap.is_some() as u8);
            for (key, value) in tree {
                print!(" {}:{}", key, value.unwrap_or(0));
            }
            println!();
        }
    }
}
