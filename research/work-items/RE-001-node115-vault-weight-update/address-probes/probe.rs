use std::io::{self, BufRead};
use weights::amount::{AddressIndex, AddressRow};

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|w| w.parse::<u64>().unwrap());
        let hash = fields.next().unwrap();
        let mut key = || std::array::from_fn(|_| fields.next().unwrap() as u8);
        let query = key();
        let rows: Vec<_> = (0..20)
            .map(|value| AddressRow {
                key: key(),
                cached_hash: 0,
                value,
            })
            .collect();
        let buckets: Vec<_> = fields.by_ref().take(64).map(|n| n as usize).collect();
        let controls: Vec<_> = fields.map(|n| n as u8).collect();
        let index = AddressIndex {
            rows: &rows,
            buckets: &buckets,
            controls: &controls,
        };
        match std::panic::catch_unwind(|| index.find(&query, |_| hash)) {
            Ok(Some(i)) => println!("{i}"),
            Ok(None) => println!("miss"),
            Err(e) => {
                assert!(e
                    .downcast_ref::<String>()
                    .unwrap()
                    .contains("index out of bounds"));
                println!("bounds");
            }
        }
    }
}
