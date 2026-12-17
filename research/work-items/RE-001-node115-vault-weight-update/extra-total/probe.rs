use std::io::{self, BufRead};
use std::sync::OnceLock;
use weights::amount::{AmountOverflow, AmountStore, ThirdAmounts, ThirdIndex, ThirdValue};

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
        let [mode, a, b, x, y, base, held] = std::array::from_fn(|_| args.next().unwrap());
        let key = std::array::from_fn(|i| i as u8);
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
        let result = ctx.finish(&key, base as i64, held, |site| {
            events.push(match site {
                AmountOverflow::UnsignedSum => 'U',
                AmountOverflow::SignedTotal => 'S',
            })
        });
        assert!(fallback.get().is_some());
        println!("{result} {events}");
    }
}
