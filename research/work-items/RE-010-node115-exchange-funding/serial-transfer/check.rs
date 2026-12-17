use settlement::{settle, Position, Timestamp};
use std::collections::BTreeMap;
fn main() {
    let rates = (1..=144)
        .map(|i| (20000 * i, (i as f64 - 72.) / 1024.))
        .collect();
    let time = Timestamp {
        date_word: 0xfd0016.try_into().unwrap(),
        seconds: 59,
        nanos: 501,
    };
    for i in 0..290 {
        let key = i * 10000;
        let mut positions = BTreeMap::from([(
            key,
            Position {
                size: 3,
                margin_mode: 0,
                isolated_balance: 100,
                funding_accumulators: [5, -6, 7],
            },
        )]);
        let mut balance = 100;
        let output = settle(
            &mut positions,
            &rates,
            &[1000000],
            &mut balance,
            [1; 20],
            Some(time),
        )
        .unwrap();
        let rate = output.records.first().map_or(0, |r| {
            assert_eq!(key, r.asset);
            r.rate.to_bits()
        });
        let [a, b, c] = positions[&key].funding_accumulators.map(|x| x as u64);
        println!(
            "{key} {} {rate} {} {} {a} {b} {c}",
            output.records.len(),
            output.total_payment as u64,
            balance as u64
        );
    }
}
