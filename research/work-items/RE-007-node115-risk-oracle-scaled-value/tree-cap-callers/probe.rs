use node115_risk_oracle_scaled_value::{validate_cap, AssetRow, SmallMap, ValueBook};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let asset: u64 = fields.next().unwrap().parse().unwrap();
        let value: i64 = fields.next().unwrap().parse().unwrap();
        let factor = fields.next().unwrap().parse().unwrap();
        let cap = fields.next().unwrap().parse().unwrap();
        let book = ValueBook {
            head: [0; 0xf0],
            values: SmallMap::Large(
                (10001..=10011)
                    .map(|k| (k, if k == asset { value } else { 42_000_000 }))
                    .collect(),
            ),
            mid: [0; 0x38],
            rows: (0..13)
                .map(|i| AssetRow {
                    f00: [0; 4],
                    factor: if i == asset % 10000 { factor } else { -1 },
                    f28: [0; 7],
                })
                .collect(),
        };
        println!("{:?}", validate_cap(&book, asset, cap));
    }
}
