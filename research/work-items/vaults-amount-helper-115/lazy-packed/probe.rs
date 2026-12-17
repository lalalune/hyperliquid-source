use std::io::{self, BufRead};
use std::sync::OnceLock;
use vaults::amount::*;
use vaults::weight_update::amount::{
    AddressIndex, AddressRow, AmountIndex, BaseFallback, HeldFallback, IndexedAmounts,
};
use vaults::weight_update::amount::{AmountStore, ThirdAmounts, ThirdIndex, ThirdValue};

fn store<const N: usize>(shape: u64, value: u64, lane: usize) -> AmountStore<N> {
    let mut payload = [13; N];
    payload[lane] = value;
    let rows = (0..7).map(|i| {
        let mut row = payload;
        if i != 0 {
            row[lane] = 101;
        }
        (2 * i + shape % 2, row)
    });
    if shape < 2 {
        AmountStore::Tree(rows.collect())
    } else {
        AmountStore::Ring(rows.collect())
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut args = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let [mode, a, b, x, y, base, held, salt] = std::array::from_fn(|_| args.next().unwrap());
        let key = std::array::from_fn(|i| (i as u8).wrapping_add(salt as u8));
        let mut addr = key;
        addr[19] ^= (mode & 1) as u8;
        let row = ThirdValue {
            store: store(a, x, 3),
            ..ThirdValue::default()
        };
        let index = if mode & 2 == 0 {
            ThirdIndex::Tree([(addr, row)].into())
        } else {
            ThirdIndex::Ring([(addr, row)].into())
        };
        let fallback = OnceLock::new();
        if mode & 4 != 0 {
            fallback.get_or_init(ThirdValue::default);
        }
        let ctx = ThirdAmounts {
            addresses: &index,
            factors: &store(b, y, 15),
            fallback: &fallback,
        };
        let mut events = String::from("-");
        let scenario = args.next().unwrap();
        let mut values = [[0; 12]; 2];
        values[0][4] = 3;
        values[1][4] = if scenario == 2 { 1 << 63 } else { 5 };
        let mut table = || {
            let seeds = [args.next().unwrap(), args.next().unwrap()];
            let count = args.next().unwrap();
            let keys = (0..count)
                .map(|_| {
                    let mut k = key;
                    let lane = args.next().unwrap();
                    if lane != 20 {
                        k[lane as usize] ^= args.next().unwrap() as u8;
                    }
                    k
                })
                .collect::<Vec<_>>();
            let buckets = (0..args.next().unwrap())
                .map(|_| (args.next().unwrap() as u8, args.next().unwrap() as usize))
                .collect::<Vec<_>>();
            let mut controls: Vec<_> = buckets.iter().map(|b| b.0).collect();
            controls.resize(controls.len().max(16), 255);
            controls.extend_from_within(..16);
            (
                seeds,
                keys,
                controls,
                buckets.iter().map(|b| b.1).collect::<Vec<_>>(),
            )
        };
        let (sa, ka, ca, ba) = table();
        let (sb, kb, cb, bb) = table();
        assert!(args.next().is_none());
        let cells = ka
            .into_iter()
            .map(|key| {
                let mut value = BaseFallback::default();
                value.start = base as i64;
                let divisor = if scenario == 3 { 0 } else { 3 };
                let k = if scenario == 1 { 10002 } else { 10001 };
                let rows = [
                    (0, [1 << 32, 0, 4, 0, 0, 0, 0, 0]),
                    (k, [1 | divisor << 32, 17, (-2i64) as u64, 0, 0, 0, 0, 0]),
                ];
                value.entries.rows = if salt & 1 == 0 {
                    AmountStore::Tree(rows.into())
                } else {
                    AmountStore::Ring(rows.into())
                };
                AddressRow {
                    key,
                    value,
                    cached_hash: 0,
                }
            })
            .collect::<Vec<_>>();
        let stores = kb
            .into_iter()
            .map(|key| {
                let mut value = HeldFallback::default();
                value.balances = AmountStore::Ring([(0, [held, 0, 0])].into());
                AddressRow {
                    key,
                    value,
                    cached_hash: 0,
                }
            })
            .collect::<Vec<_>>();
        let first = OnceLock::new();
        let second = OnceLock::new();
        let amounts = IndexedAmounts {
            base: AmountIndex {
                index: AddressIndex {
                    rows: &cells,
                    controls: &ca,
                    buckets: &ba,
                },
                seeds: sa,
                fallback: &first,
            },
            held: AmountIndex {
                index: AddressIndex {
                    rows: &stores,
                    controls: &cb,
                    buckets: &bb,
                },
                seeds: sb,
                fallback: &second,
            },
            third: ctx,
        };
        let result = packed_amount(&key, &amounts, &values);
        print!(
            "{}{}{} ",
            first.get().is_some() as u8,
            second.get().is_some() as u8,
            fallback.get().is_some() as u8
        );
        let (result, acc) = match result {
            Ok(pair) => pair,
            Err(e) => {
                println!("{e:?}");
                continue;
            }
        };
        for event in result.overflows {
            events.push(match event {
                AmountOverflow::Sum => 'U',
                AmountOverflow::Total => 'S',
            });
        }
        assert!(fallback.get().is_some());
        println!(
            "{} {events} {} {} {} {} {} {}",
            result.value,
            acc.signed_total,
            acc.unsigned_second,
            acc.unsigned_magnitude,
            acc.signed_offset_total,
            acc.signed_overflows,
            acc.unsigned_overflows
        );
    }
}
