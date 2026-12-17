use node115_quantity_preparation::pdi_range::PdiRange;
use pdi_lookup::PdiLookup;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let v: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let [base, index, count, present, height, ref keys @ ..] = v[..] else {
            unreachable!()
        };
        let id = PdiRange::new(0, index + 1, base)
            .unwrap()
            .get(index)
            .unwrap();
        match PdiLookup::select(id, count) {
            None => println!("{id} Reject"),
            Some(p) => println!(
                "{id} {} {} {:?}",
                p.row(),
                p.byte_offset(),
                p.probe((present != 0).then_some((keys, height)))
            ),
        }
    }
}
