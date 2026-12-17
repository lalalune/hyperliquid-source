use std::io::{self, BufRead};
use std::sync::OnceLock;
use vaults::amount::*;
use vaults::weight_update::amount::*;
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut args = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let [start, held, shape, fault, price] = std::array::from_fn(|_| args.next().unwrap());
        let key = [1; 20];
        let [initial, delta, bits, target] = std::array::from_fn(|_| args.next().unwrap());
        let mut values = [[0; 12]; 2];
        values[0][4] = price;
        values[1][4] = if fault == 2 { 1 << 63 } else { 5 };
        let mut base = BaseFallback::default();
        base.start = start as i64;
        let rows = [
            (0, [1 << 32, 0, 1, 0, 0, 0, 0, 0]),
            (10000, [1 + (1 << 32), 17, 1, 0, 0, 0, 0, 0]),
            (20000, [1 << 32, 0, 1, 0, 0, 0, 0, 0]),
            (
                if fault == 1 { 30002 } else { 30001 },
                [if fault == 3 { 0 } else { 3 << 32 }, 0, 2, 0, 0, 0, 0, 0],
            ),
        ];
        base.entries.rows = if shape == 0 {
            AmountStore::Ring(rows.into())
        } else {
            AmountStore::Tree(rows.into())
        };
        let mut bal = HeldFallback::default();
        bal.balances = AmountStore::Ring([(0, [held, 0, 0])].into());
        let first = OnceLock::new();
        let second = OnceLock::new();
        let third = OnceLock::new();
        let amounts = IndexedAmounts {
            base: AmountIndex {
                index: AddressIndex {
                    rows: &[AddressRow {
                        key,
                        value: base,
                        cached_hash: 0,
                    }],
                    controls: &[],
                    buckets: &[],
                },
                seeds: [0; 2],
                fallback: &first,
            },
            held: AmountIndex {
                index: AddressIndex {
                    rows: &[AddressRow {
                        key: [if held == 701 { 2 } else { 1 }; 20],
                        value: bal,
                        cached_hash: 0,
                    }],
                    controls: &[],
                    buckets: &[],
                },
                seeds: [0; 2],
                fallback: &second,
            },
            third: ThirdAmounts {
                addresses: &ThirdIndex::Ring(Default::default()),
                factors: &AmountStore::Ring(Default::default()),
                fallback: &third,
            },
        };
        use vaults::weight_update::{AmountOwner, Value};
        let mut map = std::collections::BTreeMap::from([(
            [4; 20],
            Value {
                ratio: f64::from_bits(bits),
                tail: std::array::from_fn(|i| i as u8),
            },
        )]);
        let request = PackedWeightUpdate {
            initial: initial as i64,
            delta: delta as i64,
            target: [target as u8; 20],
            seed: std::array::from_fn(|i| i as u8),
            owner: AmountOwner {
                key: [3; 20],
                mode: 2,
                children: Some(&[[1; 20]]),
            },
        };
        let status = match request.apply(&mut map, &amounts, &values, |_| {}) {
            Ok(()) => "ok",
            Err(([1, ..], stop)) => match stop {
                BaseStop::Bounds { .. } => "bounds",
                BaseStop::InvalidProduct => "unwrap",
                BaseStop::ZeroDivisor => "divide",
            },
            Err(_) => unreachable!(),
        };
        print!("{status}");
        for (k, v) in map {
            assert_eq!(k, [k[0]; 20]);
            print!(" {}=", k[0]);
            for byte in v.ratio.to_le_bytes().into_iter().chain(v.tail) {
                print!("{byte:02x}");
            }
        }
        println!();
    }
}
