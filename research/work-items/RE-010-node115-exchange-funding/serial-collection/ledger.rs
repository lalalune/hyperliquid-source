use exchange::funding_settlement::{FundingAccount, FundingLedger};
use exchange::funding_settlement_user::{Position, Timestamp};
fn main() {
    let rates = (1..=144)
        .map(|i| (20000 * i, (i as f64 - 72.) / 1024.))
        .collect();
    let time = Timestamp {
        date_word: 0xfd0016.try_into().unwrap(),
        seconds: 59,
        nanos: 501,
    };
    let user = [1; 20];
    for key in (0..290).map(|i| i * 10000) {
        let mut ledger = FundingLedger::default();
        ledger.absolute_sizes.insert(key, i64::MIN);
        let mut acct = FundingAccount {
            cross_balance: 100,
            ..Default::default()
        };
        acct.positions.insert(
            key,
            Position {
                margin_mode: 0,
                isolated_balance: 100,
                size: 3,
                funding_accumulators: [5, -6, 7],
            },
        );
        ledger.accounts.insert(user, acct);
        let out = ledger.distribute(&rates, &[1000000], Some(time)).unwrap();
        let row = out.records.first().map_or([0; 5], |r| {
            assert_eq!((r.user, r.time), (user, time));
            [
                r.asset,
                r.payment as u64,
                r.size as u64,
                r.rate.to_bits(),
                r.notional as u64,
            ]
        });
        let acct = &ledger.accounts[&user];
        let [a, b, c] = acct.positions[&key].funding_accumulators.map(|v| v as u64);
        assert!(ledger.touched.iter().all(|u| *u == user));
        println!(
            "{key} {} {} {} {} {} {} {} {} {} {} {a} {b} {c}",
            out.records.len(),
            out.total_payment as u64,
            row[0],
            row[1],
            row[2],
            row[3],
            row[4],
            acct.cross_balance as u64,
            ledger.absolute_sizes[&key] as u64,
            ledger.touched.len()
        );
    }
}
