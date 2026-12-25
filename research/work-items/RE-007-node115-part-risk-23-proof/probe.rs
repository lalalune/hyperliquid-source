//! Offline vector driver for the real crate. Inputs have unit scale and divisor.
use node115_scale_zero_caller::{
    Metadata, Value,
    tick::{Asset, Progress, Spot, through_tick},
};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let row = line.unwrap();
        let mut fields = row.split_whitespace();
        let n = fields.next().unwrap().parse().unwrap();
        let diff = fields.next().unwrap().parse().unwrap();
        let fixed = fields.next().unwrap() == "1";
        let mut map = BTreeMap::new();
        for (key, operand) in [(7, n), (1, 1)] {
            map.insert(
                key,
                Value {
                    tag: 1,
                    saved_word: key,
                    scale_operand: operand,
                },
            );
        }
        let spot = Spot {
            assets: &[Asset { base: 0, quote: 2 }],
            tokens: &[
                Metadata {
                    byte48: 0,
                    byte49: 1,
                },
                Metadata {
                    byte48: 3,
                    byte49: 3,
                },
                Metadata {
                    byte48: 0,
                    byte49: diff,
                },
            ],
            fixed_tick_bases: &BTreeSet::from([if fixed { 0 } else { 2 }]),
        };
        let Progress::BeforeSavedWordBranch {
            saved_word,
            scaled,
            price,
            tick,
            next,
        } = through_tick(&map, 0, 7, 1, &spot)
        else {
            panic!("unexpected early exit")
        };
        assert_eq!((saved_word, scaled), (7, n));
        println!("{price} {tick} {next}");
    }
}
