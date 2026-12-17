use std::io::{self, BufRead};
use std::sync::OnceLock;
use vaults::amount::*;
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
        let [mode, a, b, x, y, base, held, flags] = std::array::from_fn(|_| args.next().unwrap());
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
        let items = [(
            10001,
            ConversionRow {
                tag: 1,
                divisor: 3,
                offset: 17,
                multiplier: -2,
                precision: 0,
            },
        )];
        let cell = ConversionCell {
            start: base as i64,
            items: &items,
        };
        let default = ConversionCell {
            start: 42,
            items: &[],
        };
        let balances = [(0, [held, 0, 0])].into();
        let other = [(0, [199, 0, 0])].into();
        let (result, acc) = vault_amount_with_third(
            &key,
            (flags & 1 == 0).then_some(cell),
            default,
            &[3, 5],
            (flags & 2 == 0).then_some(HeldStore::Tree(&balances)),
            HeldStore::Tree(&other),
            &ctx,
        )
        .unwrap();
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
