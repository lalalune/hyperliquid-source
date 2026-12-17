use exchange::{
    funding_settlement::{DistributionFault, FundingAccount, FundingLedger},
    funding_settlement_user::{Fault, Position, Timestamp},
};

fn pos(
    margin_mode: u8,
    isolated_balance: i64,
    size: i64,
    funding_accumulators: [i64; 3],
) -> Position {
    Position {
        margin_mode,
        isolated_balance,
        size,
        funding_accumulators,
    }
}

fn main() {
    let rates = [0, 1, 2, 3, 4, 10000].map(|k| (k, 0.5)).into();
    let prices = [20, 30, 1 << 63, i64::MAX as u64];
    for timed in [false, true] {
        let time = timed.then_some(Timestamp {
            date_word: 0xfd0016.try_into().unwrap(),
            seconds: 59,
            nanos: 501,
        });
        for (fault, (key, size)) in [(4, 0), (4, 1), (2, -1), (3, 2)].into_iter().enumerate() {
            for prefix in 0..=2 {
                for mode in 0..=1 {
                    let mut second = FundingAccount {
                        cross_balance: 100,
                        ..Default::default()
                    };
                    for k in 0..prefix {
                        second.positions.insert(
                            k,
                            pos(
                                (mode + k as u8) % 2,
                                40 + k as i64,
                                2 - 3 * k as i64,
                                [6, -7, 8],
                            ),
                        );
                    }
                    second.positions.insert(key, pos(mode, 71, size, [1, 2, 3]));
                    second.positions.insert(10000, pos(0, 55, 1, [4, 5, 6]));
                    let mut ledger = FundingLedger::default();
                    ledger.accounts.insert(
                        [1; 20],
                        FundingAccount {
                            cross_balance: 90,
                            positions: [(0, pos(0, 10, 4, [0; 3]))].into(),
                        },
                    );
                    ledger.accounts.insert([2; 20], second);
                    ledger.accounts.insert(
                        [3; 20],
                        FundingAccount {
                            cross_balance: 110,
                            positions: [(1, pos(1, 45, 2, [0; 3]))].into(),
                        },
                    );
                    let DistributionFault::User { user, cause } =
                        ledger.distribute(&rates, &prices, time).unwrap_err()
                    else {
                        panic!()
                    };
                    assert_eq!(user, [2; 20]);
                    assert!(ledger.touched.is_empty() && ledger.absolute_sizes.is_empty());
                    let (kind, asset) = match cause {
                        Fault::OracleIndex { asset } => (0, asset),
                        Fault::NotionalRange { asset } => (1, asset),
                    };
                    print!("{} {fault} {prefix} {mode} {kind} {asset}", timed as u8);
                    for account in ledger.accounts.values() {
                        print!(" {}", account.cross_balance as u64);
                        for p in account.positions.values() {
                            print!(" {}", p.isolated_balance as u64);
                            for a in p.funding_accumulators {
                                print!(" {}", a as u64);
                            }
                        }
                    }
                    println!();
                }
            }
        }
    }
}
