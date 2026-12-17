// Compare only the scaled payout stage against the existing offline fees crate.
use node115_assets::qtys::NoopOverflowSink;
use node115_fees::credit::{FeeDistributionRecord, FeeLedger, SecondarySplitRow};
use std::io::{self, BufRead};

fn main() {
    let mut cases = 0;
    for line in io::stdin().lock().lines().map_while(Result::ok) {
        let Some((input, expected)) = line.split_once(" payouts ") else {
            continue;
        };
        let amount = input.split_whitespace().last().unwrap().parse().unwrap();
        let rows = [29000, 33333]
            .into_iter()
            .enumerate()
            .map(|(i, numerator)| SecondarySplitRow {
                numerator,
                recipient: [i as u8; 20],
            })
            .collect();
        let record = FeeDistributionRecord {
            secondary: Some((rows, amount, [2; 20])),
            ..Default::default()
        };
        let mut ledger = FeeLedger::default();
        ledger.distribute(
            [3; 20],
            7,
            &record.scale_x100().unwrap(),
            &mut NoopOverflowSink,
        );
        let mut actual = vec![];
        for i in 0..3 {
            let key = ([i; 20], 7);
            let first = ledger.primary_cells.get(&key).map(|c| c.credit);
            assert_eq!(first, ledger.secondary_credits.get(&key).copied());
            assert_ne!(first, Some(0));
            actual.push(first.unwrap_or(0).to_string());
        }
        assert_eq!(actual.join(" "), expected, "{input}");
        cases += 1;
    }
    assert_eq!(cases, 10);
    println!("{cases} scaled splits agree in both maps");
}
