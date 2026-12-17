use node115_spot_scalar_conversions::{AssetLinks, batch_asset_key};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let words: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let [
            tag,
            route,
            pair,
            base,
            present,
            key,
            value,
            linked,
            id,
            a,
            b,
        ] = words[..]
        else {
            panic!()
        };
        let mut record = [0; 64];
        record[..2].copy_from_slice(&(tag as u16).to_le_bytes());
        record[16] = route as u8;
        record[24..32].copy_from_slice(&pair.to_le_bytes());
        let links = AssetLinks {
            token: (present != 0).then_some([key, value]),
            sides: (linked != 0).then_some([id, a, b]),
        };
        let pairs = vec![[base, !base]; 2];
        match batch_asset_key(&record, &pairs, links) {
            Ok(Some(s)) => println!("{s}"),
            Ok(None) => println!("skip"),
            Err(e) => println!("{e:?}"),
        }
    }
}
