use spot::{indexed::*, *};
use std::io::stdin;

fn bytes<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

fn empty<const N: usize>() -> LinkTable<'static, N> {
    LinkTable {
        rows: &[],
        controls: &[],
        buckets: &[],
        seeds: [0; 2],
    }
}

fn main() {
    let mut totals = [0; 4];
    for line in stdin().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let state = bytes(fields.next().unwrap());
        let mut num = || fields.next().unwrap().parse::<u64>().unwrap();
        let pairs = [[num(), num()]; 10];
        let tokens = [Decimals {
            field_48: num() as u8,
            field_49: num() as u8,
        }; 8];
        let actual = removed_trigger(&state, &pairs, &tokens, (&empty(), &empty()));
        let expected = fields.next().unwrap();
        let index = match expected {
            "token" => {
                assert_eq!(actual, Err(BatchError::Scalar(Stop::TokenIndex)));
                1
            }
            "sub" => {
                assert_eq!(actual, Err(BatchError::Scalar(Stop::DecimalScale)));
                2
            }
            s if s.starts_with("pair:") => {
                assert_eq!(actual, Err(BatchError::Lookup(LookupError::PairIndex)));
                3
            }
            name => {
                let view = actual.unwrap();
                assert_eq!(view.key, name);
                let raw = bytes::<120>(fields.next().unwrap());
                let word = |i: usize| u64::from_le_bytes(raw[i..i + 8].try_into().unwrap());
                let q = view.scalars;
                assert_eq!(u64::from(q.second_present), word(0));
                assert_eq!(q.second_price.to_bits(), word(8));
                assert_eq!(q.first_price.to_bits(), word(40), "trigger price");
                assert_eq!(q.side, raw[48], "stored side");
                assert_eq!(q.amount.to_bits(), word(56));
                assert_eq!(view.reserved, raw[64..80]);
                assert_eq!(q.interval, word(80));
                assert_eq!(view.timestamp_ms, word(88), "timestamp");
                assert_eq!(view.context, raw[96..116]);
                assert_eq!(view.flags, raw[116..119]);
                0
            }
        };
        totals[index] += 1;
    }
    assert!(totals.iter().all(|&n| n > 0));
    println!("ok token sub pair {totals:?}");
}
