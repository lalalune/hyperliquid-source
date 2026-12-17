use exchange::funding_settlement::{DistributionFault, FundingAccount, FundingLedger};
use exchange::funding_settlement_user::{Fault, Position, Timestamp};
use std::collections::BTreeMap;

fn user(id: u8, size: i64, mode: u8, balance: i64) -> ([u8; 20], FundingAccount) {
    (
        [id; 20],
        FundingAccount {
            cross_balance: balance,
            positions: BTreeMap::from([(
                0,
                Position {
                    size,
                    margin_mode: mode,
                    isolated_balance: balance,
                    funding_accumulators: [0; 3],
                },
            )]),
        },
    )
}
fn timestamp() -> Option<Timestamp> {
    Some(Timestamp {
        date_word: 0xfd0016.try_into().unwrap(),
        seconds: 1,
        nanos: 10,
    })
}

#[test]
fn first_equal_notional_wins_even_with_an_odd_tail() {
    let mut ledger = FundingLedger {
        accounts: BTreeMap::from([user(9, 1, 0, 100), user(7, 2, 1, 100), user(8, 2, 0, 100)]),
        ..Default::default()
    };
    let result = ledger
        .distribute(&BTreeMap::from([(0, 0.5)]), &[5], timestamp())
        .unwrap();
    assert_eq!(
        result.records.iter().map(|r| r.payment).collect::<Vec<_>>(),
        [-5, -5, -2]
    );
    assert_eq!(result.total_payment, -12);
    assert_eq!(result.adjustment.unwrap().user, [7; 20]);
    assert_eq!(
        ledger.accounts[&[7; 20]].positions[&0].isolated_balance,
        107
    );
    assert_eq!(ledger.accounts[&[7; 20]].cross_balance, 100);
    assert_eq!(
        ledger.accounts[&[7; 20]].positions[&0].funding_accumulators,
        [5; 3]
    );
    assert_eq!(ledger.accounts[&[8; 20]].cross_balance, 95);
    assert_eq!(ledger.touched, [[7; 20]].into_iter().collect());
}

#[test]
fn zero_aggregate_skips_correction_and_zero_time_skips_records() {
    let mut ledger = FundingLedger {
        accounts: BTreeMap::from([user(1, 1, 0, 0), user(2, -1, 1, 0)]),
        ..Default::default()
    };
    let rates = BTreeMap::from([(0, 1.)]);
    let empty = ledger.distribute(&rates, &[1], None).unwrap();
    assert!(empty.records.is_empty());
    let result = ledger.distribute(&rates, &[1], timestamp()).unwrap();
    assert_eq!(result.total_payment, 0);
    assert!(result.adjustment.is_none());
    assert_eq!(ledger.accounts[&[1; 20]].cross_balance, -1);
    assert_eq!(ledger.accounts[&[2; 20]].positions[&0].isolated_balance, 1);
    assert!(ledger.touched.is_empty());
    assert!(ledger.absolute_sizes.is_empty());
}

#[test]
fn signed_sum_and_size_adjustments_saturate_separately() {
    let mut ledger = FundingLedger {
        accounts: BTreeMap::from([user(1, 1, 0, 0), user(2, 1, 0, 0), user(3, -1, 1, 0)]),
        ..Default::default()
    };
    ledger.absolute_sizes.insert(0, i64::MIN);
    let result = ledger
        .distribute(&BTreeMap::from([(0, 1e20)]), &[1], timestamp())
        .unwrap();
    assert_eq!(result.total_payment, -1);
    assert_eq!(ledger.accounts[&[1; 20]].cross_balance, -i64::MAX + 1);
    assert_eq!(ledger.absolute_sizes[&0], i64::MIN + 1);
    assert_eq!(result.saturations, 2);
}

#[test]
fn invalid_oracle_and_absolute_size_stop_before_different_writes() {
    let rates = BTreeMap::from([(0, 1.)]);
    let mut ledger = FundingLedger {
        accounts: BTreeMap::from([user(1, i64::MIN, 0, 0)]),
        ..Default::default()
    };
    assert!(matches!(
        ledger.distribute(&rates, &[], None),
        Err(DistributionFault::User {
            cause: Fault::OracleIndex { asset: 0 },
            ..
        })
    ));
    assert!(ledger.touched.is_empty());
    assert!(matches!(
        ledger.distribute(&rates, &[1], timestamp()),
        Err(DistributionFault::AbsoluteSize { .. })
    ));
    assert_eq!(ledger.accounts[&[1; 20]].cross_balance, 0);
    assert!(ledger.touched.contains(&[1; 20]));
}

#[test]
fn active_tree_filters_before_oracle_lookup_and_empty_means_none() {
    let mut ledger = FundingLedger {
        accounts: BTreeMap::from([user(1, 3, 1, 12), user(2, 4, 0, 17)]),
        active_users: Some(Default::default()),
        ..Default::default()
    };
    let rates = BTreeMap::from([(0, 1.0)]);
    assert!(ledger
        .distribute(&rates, &[], timestamp())
        .unwrap()
        .records
        .is_empty());
    ledger.active_users.as_mut().unwrap().insert([1; 20]);
    let result = ledger.distribute(&rates, &[1], timestamp()).unwrap();
    assert_eq!(result.records.len(), 1);
    assert_eq!(result.records[0].user, [1; 20]);
    assert_eq!(
        ledger.accounts[&[2; 20]].positions[&0].funding_accumulators,
        [0; 3]
    );
    assert_eq!(ledger.accounts[&[2; 20]].cross_balance, 17);
}

#[test]
fn residual_notifies_zero_leverage_after_size_writes() {
    use exchange::clearinghouse::leverage_aggregate::{Fault as LeverageFault, Row, User};
    let key = [1; 20];
    let rates = BTreeMap::from([(0, f64::from_bits(0x3eea_36e2_eb1c_432c))]);
    for value in [1234, u32::MAX as u64, 1 << 32, 1 << 63] {
        let row = Row {
            price: 1,
            side_values: [value, 1234],
            side_quantities: [0, 0],
            size: 1,
            leverage: 7,
        };
        let secondary = User {
            assets: BTreeMap::from([(0, row)]),
            aggregate: 1000,
        };
        let mut ledger = FundingLedger {
            accounts: BTreeMap::from([user(1, 3, 0, 100), user(2, -2, 1, 100)]),
            leverage_users: BTreeMap::from([(key, secondary)]),
            ..Default::default()
        };
        let mut bypass = ledger.clone();
        bypass.zero_leverage.insert(([2; 20], 0));
        bypass
            .distribute(&rates, &[1_000_000], timestamp())
            .unwrap();
        assert_eq!(bypass.leverage_users, ledger.leverage_users);

        ledger.zero_leverage.insert((key, 0));
        assert_eq!(
            ledger
                .distribute(&rates, &[1_000_000], timestamp())
                .unwrap_err(),
            DistributionFault::Leverage {
                user: key,
                asset: 0,
                cause: LeverageFault::NewLeverageZero,
            }
        );
        assert_eq!(ledger.leverage_users[&key].assets[&0].leverage, 0);
        assert_eq!(ledger.leverage_users[&key].aggregate, 1000);
        assert_eq!(ledger.accounts[&key].cross_balance, 76);
        assert_eq!(
            ledger.accounts[&[2; 20]].positions[&0].isolated_balance,
            124
        );
        assert_eq!(ledger.touched, [key].into_iter().collect());
        assert_eq!(ledger.absolute_sizes[&0], 0);
        // The same zero is now present in both stores.
        ledger
            .distribute(&rates, &[1_000_000], timestamp())
            .unwrap();
        assert_eq!(ledger.leverage_users[&key].aggregate, 1000);
    }
}
