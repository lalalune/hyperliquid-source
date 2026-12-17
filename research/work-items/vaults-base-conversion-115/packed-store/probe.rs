use std::io::{self, BufRead};
use vaults::amount::{convert_base_store, ConversionStop::*};
use vaults::weight_update::amount::{AmountStore, BaseFallback};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut it = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let mut cell = BaseFallback::default();
        cell.start = it.next().unwrap() as i64;
        let tree = it.next().unwrap() == 1;
        let values = (0..it.next().unwrap())
            .map(|_| {
                let mut row = [0x3c3c3c3c3c3c3c3c; 12];
                row[4] = it.next().unwrap();
                row
            })
            .collect::<Vec<_>>();
        let items = (0..it.next().unwrap()).map(|_| {
            (
                it.next().unwrap(),
                std::array::from_fn(|_| it.next().unwrap()),
            )
        });
        cell.entries.rows = if tree {
            AmountStore::Tree(items.collect())
        } else {
            AmountStore::Ring(items.collect())
        };
        match convert_base_store(&cell, &values) {
            Ok(a) => println!(
                "ok {} {} {} {} {} {}",
                a.signed_total,
                a.unsigned_second,
                a.unsigned_magnitude,
                a.signed_offset_total,
                a.signed_overflows,
                a.unsigned_overflows
            ),
            Err(IndexOutOfBounds { index, len }) => println!("bounds {index} {len}"),
            Err(UnwrapPanic) => println!("unwrap"),
            Err(DivideByZeroHalt) => println!("div0"),
        }
    }
}
