use std::cell::RefCell;
use std::io::{self, BufRead};
use weights::{AmountOwner, OverflowSite, WeightChange};

fn main() {
    let mut keys = [[0; 20]; 4];
    for (i, key) in keys.iter_mut().enumerate() {
        key[19] = i as u8;
    }
    for line in io::stdin().lock().lines() {
        let row: Vec<i64> = line
            .unwrap()
            .split_whitespace()
            .map(|v| v.parse().unwrap())
            .collect();
        let events = RefCell::new(String::new());
        let _change = WeightChange::prepare_with_lookups(
            row[0],
            row[1],
            AmountOwner {
                key: keys[0],
                mode: row[2] as u32,
                children: Some(&keys[1..]),
            },
            |key| {
                let index = keys.iter().position(|k| k == &key).unwrap();
                events.borrow_mut().push(char::from(b'0' + index as u8));
                row[3 + index]
            },
            |site| {
                events.borrow_mut().push(match site {
                    OverflowSite::Total => 'T',
                    OverflowSite::ChildAmount => 'C',
                })
            },
        );
        println!("{}", events.into_inner());
    }
}
