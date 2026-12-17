use node115_fee_active_scaling::{FillClassification, FillMarket, FillProbe, FillStop};
use std::io::{self, BufRead};

struct Probe(u64, u64, u64, u64);
impl FillProbe for Probe {
    fn entry(&mut self, key: u64) -> (u8, u64) {
        print!("P{key} ");
        (self.0 as u8, self.1)
    }
    fn linked(&mut self, key: u64) -> (u8, u64) {
        print!("Q{key} ");
        (self.2 as u8, self.3)
    }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut words = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let [key, tree, len, t, i, linked, u, j, raw, count, kind, gross] =
            std::array::from_fn(|_| words.next().unwrap());
        let mut pair = [[0u8; 296]; 2];
        pair[0][256] = 1;
        pair[1][256] = 2;
        for (offset, val) in [(56, kind), (64, 1), (120, 2), (152, gross)] {
            pair[0][offset..offset + 8].copy_from_slice(&val.to_le_bytes());
        }
        let entries = [[10, 19, 111], [20, 29, 222]];
        let table = [[0; 4], [key, 42, 0, 0]];
        let market = FillMarket {
            table: &table[..count as usize],
            fifth_keys: &[9, 20, 1 << 63, u64::MAX],
            classification: FillClassification {
                sorted_keys: if tree == 0 { &[] } else { &[29] },
                entries: &entries[..len as usize],
                linked_count: linked,
            },
            factor: 0.5,
        };
        match market.prepare(&pair, 0, 1, raw, &mut Probe(t, i, u, j)) {
            Err(FillStop::SignedConversion) => println!("fail"),
            Err(FillStop::Spot(e)) => println!("S{},{}", e.index, e.count),
            Err(FillStop::Fallback(e)) => println!("F{},{}", e.index, e.count),
            Err(FillStop::Classification(e)) => println!("B{},{}", e.index, e.count),
            Ok((amount, route)) => {
                print!("{} {} ", amount.scaled, amount.credit);
                match route {
                    None => println!("skip"),
                    Some(r) => println!("{} {}", r.key, r.peer.or(r.current).map_or(0, |p| p[0])),
                }
            }
        }
    }
}
