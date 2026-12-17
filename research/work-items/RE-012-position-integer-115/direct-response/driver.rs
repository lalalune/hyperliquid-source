use asset::Assets;
use std::collections::BTreeMap;
use std::io::{self, BufRead};
use tier_binding::{Metadata, Snapshot};

fn main() {
    let mut globals = [[0; 4]; 50];
    globals[49] = [1, 2, 0, 1];
    let mut row = [0; 40];
    row[..8].copy_from_slice(&6u64.to_le_bytes());
    row[32] = 79;
    let tiers = Snapshot {
        globals: Some(&globals),
        metadata: Metadata::Tree(&BTreeMap::new()),
        allocations: &BTreeMap::from([(2, vec![row])]),
        trees: &BTreeMap::new(),
    };
    let regions = BTreeMap::from([(7, vec![0x51, 0, 0x52, 0x53])]);
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let hex = fields.next().unwrap();
        let mut bytes = [0; 60];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
        }
        let mut read = || fields.next().unwrap().parse::<u64>().unwrap();
        let key = read();
        let mut marks = [[0; 96]; 2];
        marks[1][32..40].copy_from_slice(&read().to_le_bytes());
        let mut rows = [[0; 32]; 2];
        rows[1][29] = read() as u8;
        rows[1][8] = 7;
        rows[1][16] = 3;
        let assets = Assets {
            group: read(),
            rows: &rows[..read() as usize],
            regions: &regions,
        };
        match direct::direct(&bytes, key, &marks, &assets, &tiers) {
            Ok(None) => println!("empty"),
            Err(e) => println!("{e:?}"),
            Ok(Some(r)) => {
                let n = r.numbers;
                let mut words = vec![
                    n.entry_price.map(f64::to_bits),
                    Some(n.tag as u64),
                    Some(n.divisor as u64),
                ];
                words.extend(n.values.map(|v| Some(v.to_bits())));
                println!(
                    "{words:?} {:?} {} {}",
                    r.asset.name, r.asset.decimals, r.range
                );
            }
        }
    }
}
