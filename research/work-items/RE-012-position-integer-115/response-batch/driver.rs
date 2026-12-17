use asset::Assets;
use response_batch::{collect, Input, View};
use std::{
    collections::BTreeMap,
    io::{self, BufRead},
};
use tier_binding::{Metadata, Snapshot};

fn main() {
    let mut marks = [[0; 96]; 2];
    marks[0][32..40].copy_from_slice(&400000u64.to_le_bytes());
    marks[1][32..40].copy_from_slice(&600000u64.to_le_bytes());
    let mut assets = [[0; 32]; 2];
    for i in 0..2 {
        assets[i][8] = 7 + i as u8;
        assets[i][16] = 1;
    }
    let assets = Assets {
        group: 1,
        rows: &assets,
        regions: &BTreeMap::from([(7, vec![65]), (8, vec![66])]),
    };
    let mut slot = [0; 40];
    slot[32] = 3;
    let tiers = Snapshot {
        globals: Some(&[[1, 9, 0, 1]; 50]),
        metadata: Metadata::Tree(&BTreeMap::new()),
        allocations: &BTreeMap::from([(9, vec![slot])]),
        trees: &BTreeMap::new(),
    };
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let groups: &[&[[u8; 96]]] = &[&[], &marks];
        let view = match fields.next().unwrap() {
            "D" => View::Direct(&marks),
            _ => View::Grouped {
                groups,
                words: &|key, p| {
                    assert_ne!(&p[16..24], &[0; 8]);
                    (-700000, if key == 10000 { 500000 } else { 250000 })
                },
            },
        };
        let split = fields.next().unwrap().parse().unwrap();
        let rows: Vec<Input> = fields
            .map(|raw| {
                std::array::from_fn(|i| u8::from_str_radix(&raw[2 * i..2 * i + 2], 16).unwrap())
            })
            .collect();
        let (a, b) = rows.split_at(split);
        match collect([a, b], view, &assets, &tiers) {
            Err(stop) => println!("{stop:?}"),
            Ok(batch) => {
                print!("{}", batch.capacity);
                for g in batch.rows {
                    let r = g.response;
                    print!(
                        " {}:{}:{}:{}:{}:{}:{}",
                        r.asset.name[0],
                        r.numbers.tag,
                        r.numbers.divisor,
                        r.numbers.values[0].to_bits(),
                        r.numbers.values[1].to_bits(),
                        r.range,
                        g.candidate.map_or(0, f64::to_bits)
                    );
                }
                println!();
            }
        }
    }
}
