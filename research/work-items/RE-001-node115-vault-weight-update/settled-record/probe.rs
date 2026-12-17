use std::collections::BTreeMap;
use std::io::{self, BufRead};
use weights::{RecordOverflow, Value, WeightChange};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut f = line.split_whitespace().map(|x| x.parse::<u64>().unwrap());
        let [initial, delta, occupied] = std::array::from_fn(|_| f.next().unwrap());
        let aux = std::array::from_fn(|_| f.next().unwrap() as u8);
        let mut record = || Value {
            ratio: f64::from_bits(f.next().unwrap()),
            tail: std::array::from_fn(|_| f.next().unwrap() as u8),
        };
        let mut map = BTreeMap::from([([17; 20], record())]);
        if occupied != 0 {
            map.insert([204; 20], record());
        }
        let change = WeightChange::prepare(initial as i64, delta as i64, || {});
        let mut log = String::from("-");
        let result = change
            .settle_transfer(&mut map, [204; 20], aux, |site| {
                log.push(match site {
                    RecordOverflow::Unsigned => 'U',
                    RecordOverflow::Signed => 'S',
                })
            })
            .unwrap();
        print!("{} {log}", result.to_bits());
        for v in map.values() {
            print!(" ");
            for b in v.ratio.to_le_bytes().iter().chain(&v.tail) {
                print!("{b:02x}");
            }
        }
        println!();
    }
}
