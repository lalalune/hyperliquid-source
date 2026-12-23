#[path = "../../../src/node115-indirect-triplet-insert/ring.rs"]
mod ring;
use node115_indirect_triplet_insert::Record;
use ring::project_ring;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_ascii_whitespace();
        let head = fields.next().unwrap().parse().unwrap();
        let n = fields.next().unwrap().parse().unwrap();
        let slots: Vec<[u8; 120]> = fields
            .map(|hex| {
                assert_eq!(hex.len(), 240);
                std::array::from_fn(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
            })
            .collect();
        let mut out = vec![
            Record {
                payload: u64::MAX,
                key: usize::MAX
            };
            n
        ];
        print!("{:?}", project_ring(&slots, head, &mut out));
        for r in out {
            print!(" {}:{}", r.payload, r.key);
        }
        println!();
    }
}
