use asset::Assets;
use std::{
    collections::BTreeMap,
    io::{self, BufRead},
};
use tier_binding::{Metadata, Snapshot};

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
        let mut word = || fields.next().unwrap().parse::<u64>().unwrap();
        let header = [word(), word(), word(), word()];
        let resolved = account_response::Resolved {
            summaries: std::array::from_fn(|_| std::array::from_fn(|_| word())),
            account_word: word() as i64,
        };
        let mut raw = fields.map(|s| {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect::<Vec<_>>()
        });
        let desc = raw.next().unwrap();
        let indirect = raw.next().unwrap();
        let slots = raw.next().unwrap();
        let flat: Vec<[u8; 72]> = slots
            .chunks_exact(72)
            .map(|s| s.try_into().unwrap())
            .collect();
        let nodes = raw
            .enumerate()
            .map(|(i, v)| (1024 * (1 + i as u64), v))
            .collect();
        let context = account_batch::Context {
            descriptor: desc.as_slice().try_into().unwrap(),
            indirect: &indirect,
            direct: &marks,
            groups: &[&[], &marks],
            words: &|key, p| {
                assert_ne!(&p[16..24], &[0; 8]);
                (-700000, if key % 2 == 0 { 500000 } else { 250000 })
            },
        };
        match account_response::response(header, &flat, &nodes, context, &assets, &tiers, resolved)
        {
            Err(e) => println!("{e:?}"),
            Ok(result) => {
                let batch = result.positions;
                let time = result.milliseconds;
                print!("{:?} ", result.values.map(f64::to_bits));
                print!("{time} {}", batch.capacity);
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
