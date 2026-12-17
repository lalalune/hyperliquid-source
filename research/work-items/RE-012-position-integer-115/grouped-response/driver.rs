use asset::Assets;
use std::{
    collections::BTreeMap,
    io::{self, BufRead},
};
use tier_binding::{Metadata, Snapshot};

fn main() {
    let regions = BTreeMap::from([(7, vec![65, 0, 90])]);
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let raw = fields.next().unwrap();
        let mut position = [0; 60];
        for (i, b) in position.iter_mut().enumerate() {
            *b = u8::from_str_radix(&raw[2 * i..2 * i + 2], 16).unwrap();
        }
        let mut read = || fields.next().unwrap().parse::<u64>().unwrap();
        let key = read();
        let mut marks = [[0; 96]; 2];
        marks[1][32..40].copy_from_slice(&read().to_le_bytes());
        let mut rows = [[0; 32]; 2];
        rows[1][29] = read() as u8;
        rows[1][16] = 3;
        rows[1][8] = 7;
        let assets = Assets {
            group: read(),
            rows: &rows[..read() as usize],
            regions: &regions,
        };
        let head = read();
        let len = read();
        let mut slots = vec![[0; 40]; 4];
        for row in &mut slots {
            row[..8].copy_from_slice(&read().to_le_bytes());
            row[24..32].copy_from_slice(&read().to_le_bytes());
            row[32] = read() as u8;
        }
        let mut globals = [[0; 4]; 50];
        globals[49] = [4, 9, head, len];
        let mut payload = [0; 8];
        payload[3..7].copy_from_slice(&globals[49]);
        let tiers = Snapshot {
            globals: Some(&globals),
            metadata: Metadata::Tree(&BTreeMap::from([(50, payload)])),
            allocations: &BTreeMap::from([(9, slots)]),
            trees: &BTreeMap::new(),
        };
        match grouped::grouped(
            &position,
            key,
            &[&[], &marks],
            -700000,
            500000,
            &assets,
            &tiers,
        ) {
            Ok(None) => println!("empty"),
            Err(e) => println!("{e:?}"),
            Ok(Some(g)) => {
                let r = g.response;
                let n = r.numbers;
                let mut words = vec![
                    n.entry_price.map(f64::to_bits),
                    Some(n.tag as u64),
                    Some(n.divisor as u64),
                ];
                words.extend(n.values.map(|x| Some(x.to_bits())));
                println!(
                    "{:?} {words:?} {:?} {} {}",
                    g.candidate.map(f64::to_bits),
                    r.asset.name,
                    r.asset.decimals,
                    r.range
                );
            }
        }
    }
}
