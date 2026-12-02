use node115_funding_read_reset::{CollectedPremium, Row, SampleInterval};
use std::collections::BTreeMap;
use std::io::{self, BufRead};

fn main() {
    let stdin = io::stdin();
    let mut lines = stdin.lock().lines().map(Result::unwrap);
    while let Some(header) = lines.next() {
        let mut fields = header.split_whitespace();
        let mut gate = SampleInterval {
            milliseconds: fields.next().unwrap().parse().unwrap(),
            last_bucket: fields.next().unwrap().parse().unwrap(),
        };
        let entered = gate.begin(fields.next().unwrap().parse().unwrap());
        let enabled = fields.next() == Some("1");
        let n: usize = fields.next().unwrap().parse().unwrap();
        let records: Vec<_> = (0..n)
            .map(|_| {
                let fields: Vec<u64> = lines
                    .next()
                    .unwrap()
                    .split_whitespace()
                    .map(|v| v.parse().unwrap())
                    .collect();
                CollectedPremium {
                    key: fields[0],
                    tag: fields[1],
                    word: fields[2],
                }
            })
            .collect();
        let mut row = Row {
            group_word: 0,
            item_count: 0,
            samples: BTreeMap::new(),
        };
        let mut aux = BTreeMap::new();
        if entered {
            row.apply_premiums(&records, enabled.then_some(&mut aux));
        }
        println!("B {}", gate.last_bucket);
        for (key, values) in row.samples {
            for v in values {
                println!("S {key} {:016x}", v.to_bits());
            }
        }
        for (key, word) in aux {
            println!("A {key} {word:016x}");
        }
    }
}
