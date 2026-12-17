use settlement::{settle, Position, Timestamp};
use std::collections::BTreeMap;

fn asset(i: u64) -> u64 {
    let high = (1u64 << 63).next_multiple_of(10000);
    i * 20000 + if i >= 32 { high } else { 0 }
}

fn main() {
    let time = Timestamp {
        date_word: 0xfd0016.try_into().unwrap(),
        seconds: 59,
        nanos: 501,
    };
    for (count, head) in [(0, 0), (64, 47), (65, 0)] {
        let rates = (0..count)
            .map(|i| {
                (
                    asset(i),
                    match i {
                        1 => -0.0,
                        2 => f64::from_bits(0x7ff8000000000033),
                        3 => f64::INFINITY,
                        4 => f64::NEG_INFINITY,
                        _ => (i as f64 - 31.) / 65536.,
                    },
                )
            })
            .collect();
        for i in 0..=count {
            for key in [asset(i), asset(i) + 10000] {
                let position = Position {
                    size: 3,
                    margin_mode: 0,
                    isolated_balance: 100,
                    funding_accumulators: [0; 3],
                };
                let mut positions = BTreeMap::from([(key, position)]);
                let mut balance = 100;
                let result = settle(
                    &mut positions,
                    &rates,
                    &[1_000_000],
                    &mut balance,
                    [1; 20],
                    Some(time),
                )
                .unwrap();
                let bits = result.records.first().map_or(0, |r| {
                    assert_eq!(r.asset, key);
                    r.rate.to_bits()
                });
                println!(
                    "{count} {head} {key} {} {bits} {} {} {}",
                    result.records.len(),
                    result.total_payment as u64,
                    balance as u64,
                    positions[&key].funding_accumulators[0] as u64
                );
            }
        }
    }
}
