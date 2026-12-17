use asset::Assets;
use response_batch::View;
use std::{
    collections::BTreeMap,
    io::{self, BufRead},
};
use tier_binding::{Metadata, Snapshot};
use tree_batch::collect_tree;

fn main() {
    let mut marks = [[0; 96]; 35];
    let mut assets = [[0; 32]; 35];
    let mut regions = BTreeMap::new();
    for i in 0..35 {
        marks[i][32..40].copy_from_slice(&[400000u64, 600000][i % 2].to_le_bytes());
        assets[i][8] = 7 + i as u8;
        assets[i][16] = 1;
        regions.insert(7 + i as u64, vec![65 + i as u8]);
    }
    let assets = Assets {
        group: 1,
        rows: &assets,
        regions: &regions,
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
                    (-700000, if key % 2 == 0 { 500000 } else { 250000 })
                },
            },
        };
        let count = fields.next().unwrap().parse().unwrap();
        let nodes = fields
            .enumerate()
            .map(|(i, raw)| {
                let bytes = (0..raw.len())
                    .step_by(2)
                    .map(|j| u8::from_str_radix(&raw[j..j + 2], 16).unwrap())
                    .collect();
                (1024 * (i as u64 + 1), bytes)
            })
            .collect();
        let mut state = [1, 0, 1024, 1, 0, 0, 0, 0, count];
        let result = collect_tree(&mut state, &nodes, view, &assets, &tiers);
        print!("{state:?} ");
        match result {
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
