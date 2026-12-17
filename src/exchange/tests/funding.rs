use exchange::{
    assets::{Pdi as Group, PDI_STRIDE},
    begin_block::{Bucket, FundingRow, FundingStop},
    bole_liquidation::BeginBlockPhase,
    dex_registry::{
        date_time_display::{Date, Time},
        disabled_record::Timestamp,
        disabled_state_codec::DisabledState,
        registry::Pdi,
        schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State},
    },
    funding_rate::Config,
    orchestrator::{Exchange, PerpDexClearinghouse},
};
use std::collections::{BTreeMap, BTreeSet};

fn setup() -> (Exchange, Bucket) {
    let mut ex = Exchange::new();
    let main = DexMetadata::Main {
        asset_to_recent_oi: vec![],
        override_max_oi_per_second: vec![],
        reset_recent_oi_bucket_guard: Default::default(),
        assets_at_open_interest_cap: Default::default(),
    };
    let ch = PerpDexClearinghouse {
        funding_samples: BTreeMap::from([
            (0, vec![0.0002, 0.0004]),
            (1, vec![]),
            (2, vec![0.0]),
            (7, vec![0.1]),
        ]),
        ..Default::default()
    };
    ex.dex_registry.register_main(main, ch).unwrap();
    let ts = Timestamp {
        date: Date::new(2025, 1).unwrap(),
        time: Time::new(0, 0).unwrap(),
    };
    let hip3 = DexMetadata::Hip3 {
        limits: Hip3Limits {
            total_oi_cap2: 0,
            oi_sz_cap_per_perp: 0,
            max_transfer_ntl2: 0,
            max_under_initial_margin_transfer_ntl2: 0,
            daily_px_range: std::num::NonZeroU64::MIN,
            max_n_users_with_positions: 0,
        },
        schema: Box::new(Hip3Schema {
            name: "edge".into(),
            full_name: "Edge".into(),
            deployer: [1; 20],
            oracle_updater: None,
            fee_recipient: None,
            asset_to_oi_cap: Default::default(),
            sub_deployers: Default::default(),
        }),
        state: Hip3State {
            last_settlement_time: ts,
            deploy_time: ts,
            n_reserve_deployments_used: 0,
            disabled_state: DisabledState::Na,
            m: true,
        },
        backstop_liquidator_state: None,
        ss: None,
        df: None,
    };
    let mut ch = PerpDexClearinghouse::default();
    ch.funding_samples.insert(70_001, vec![0.1]);
    ex.dex_registry.register_hip3(hip3, ch).unwrap();
    (
        ex,
        Bucket {
            interval_ms: 1000.try_into().unwrap(),
            last_bucket: 1,
        },
    )
}

fn row<'a>(
    group: u64,
    count: u64,
    empty: &'a BTreeMap<u64, f64>,
    exclusions: &'a BTreeSet<u64>,
) -> FundingRow<'a> {
    FundingRow {
        group: Group(group),
        item_count: count,
        exclusions,
        config: Config {
            baselines: empty,
            correction_bounds: empty,
            default_correction_bound: 0.0005,
            multipliers: empty,
        },
    }
}

#[test]
fn clocks_and_unsigned_bucket_boundaries() {
    for (i, phase) in BeginBlockPhase::SCHEDULE_ORDER.into_iter().enumerate() {
        let (_, mut b) = setup();
        assert!(!phase.advance_if_reached(&mut b, 1999, 1));
        assert_eq!(phase.advance_if_reached(&mut b, 2000, 1999), i < 4);
        assert_eq!(phase.advance_if_reached(&mut b, 0, 2000), i >= 4);
        assert_eq!(b.last_bucket, 2);
        assert!(b.advance(u64::MAX));
        assert_eq!(b.last_bucket, u64::MAX / 1000);
        assert!(!b.advance(u64::MAX));
    }
}

#[test]
fn rates_are_shared_and_missing_exclusions_only_affect_the_temporary_list() {
    let (mut ex, mut b) = setup();
    let empty = BTreeMap::new();
    let excluded = BTreeSet::from([1]);
    let baselines = BTreeMap::from([(2, 0.0)]);
    let mut rows = [row(0, 4, &empty, &excluded), row(7, 2, &empty, &excluded)];
    rows[0].config.baselines = &baselines;
    let original = &ex
        .dex_registry
        .get(Pdi::MAIN)
        .unwrap()
        .clearinghouse
        .funding_samples[&0];
    let allocation = (original.as_ptr(), original.capacity());
    let mut calls = vec![];
    let batch = ex
        .begin_block_with_funding(3, 9000, &mut b, &rows, |pdi, ch, rates| {
            calls.push(pdi);
            assert_eq!(rates.len(), 6);
            assert_eq!(rates[&0].to_bits(), 0x3eea_36e2_eb1c_432c);
            assert_eq!(rates[&70_001], 0.005);
            for k in [1, 2, 3, 70_000] {
                assert_eq!(rates[&k].to_bits(), 0);
            }
            assert!(ch.funding_samples.values().any(|v| !v.is_empty()));
            Ok::<_, ()>(())
        })
        .unwrap()
        .unwrap();
    assert_eq!(b.last_bucket, 9);
    assert_eq!(calls, [Pdi(0), Pdi(1)]);
    assert_eq!(batch.missing_keys, [3]);
    let store = &ex
        .dex_registry
        .get(Pdi(0))
        .unwrap()
        .clearinghouse
        .funding_samples;
    assert_eq!(store.keys().copied().collect::<Vec<_>>(), [0, 1, 2, 7]);
    assert!(store.values().all(Vec::is_empty));
    assert_eq!((store[&0].as_ptr(), store[&0].capacity()), allocation);
    assert_eq!(ex.end_block().updated_funding_rates, 6);
    assert_eq!(
        ex.begin_block_with_funding::<()>(4, 9999, &mut b, &rows, |_, _, _| panic!()),
        Ok(None)
    );
    assert_eq!(ex.end_block().updated_funding_rates, 0);
}

#[test]
fn only_normally_returning_rows_reset() {
    let (mut ex, mut b) = setup();
    let empty = Default::default();
    let excluded = Default::default();
    let rows = [
        row(0, 1, &empty, &excluded),
        row(7, 1, &empty, &excluded),
        row(u64::MAX, 1, &empty, &excluded),
    ];
    let outcome = ex.begin_block_with_funding(1, 2000, &mut b, &rows, |pdi, _, _| {
        if pdi.0 == 1 {
            Err(17)
        } else {
            Ok(())
        }
    });
    assert_eq!(
        outcome,
        Err(FundingStop::Settlement {
            row: Pdi(1),
            cause: 17
        })
    );
    assert!(ex
        .dex_registry
        .get(Pdi(0))
        .unwrap()
        .clearinghouse
        .funding_samples[&7]
        .is_empty());
    assert_eq!(
        ex.dex_registry
            .get(Pdi(1))
            .unwrap()
            .clearinghouse
            .funding_samples[&70_001],
        [0.1]
    );
    assert_eq!(b.last_bucket, 2);
    let short = [row(u64::MAX, 0, &empty, &excluded)];
    let mut calls = vec![];
    ex.begin_block_with_funding(2, 3000, &mut b, &short, |pdi, _, _| {
        calls.push(pdi);
        Ok::<_, ()>(())
    })
    .unwrap();
    assert_eq!(calls, [Pdi::MAIN]);
}

#[test]
fn key_overflow_precedes_every_settlement_and_does_not_undo_the_guard() {
    let empty = Default::default();
    let excluded = Default::default();
    for (group, index) in [
        (u64::MAX, 0),
        (u64::MAX / PDI_STRIDE, u64::MAX % PDI_STRIDE + 1),
    ] {
        let (mut ex, mut b) = setup();
        let rows = [
            row(0, 1, &empty, &excluded),
            row(group, index + 1, &empty, &excluded),
        ];
        let out = ex.begin_block_with_funding::<()>(1, 2000, &mut b, &rows, |_, _, _| panic!());
        assert_eq!(out, Err(FundingStop::KeyOverflow { row: Pdi(1), index }));
        assert_eq!(b.last_bucket, 2);
        assert_eq!(
            ex.dex_registry
                .get(Pdi(0))
                .unwrap()
                .clearinghouse
                .funding_samples[&0]
                .len(),
            2
        );
    }
}

#[test]
fn distribution_updates_accounts_before_reusing_sample_buffers() {
    use exchange::{
        clock::ExchangeTime, funding_settlement::FundingAccount, funding_settlement_user::Position,
    };
    let (mut ex, mut bucket) = setup();
    let empty = BTreeMap::new();
    let exclusions = BTreeSet::new();
    let rows = [row(0, 1, &empty, &exclusions)];
    let ch = &mut ex.dex_registry.get_mut(Pdi::MAIN).unwrap().clearinghouse;
    ch.oracle_prices = vec![1_000_000];
    for (id, size, margin_mode) in [(1, 3, 0), (2, -2, 1)] {
        ch.funding.accounts.insert(
            [id; 20],
            FundingAccount {
                cross_balance: 100,
                positions: BTreeMap::from([(
                    0,
                    Position {
                        size,
                        margin_mode,
                        isolated_balance: 100,
                        funding_accumulators: [0; 3],
                    },
                )]),
            },
        );
    }
    let stamp = ExchangeTime::from_words([0xfd0016, 15, 500]).unwrap();
    let (batch, reports) = ex
        .begin_block_and_settle(21, stamp, &mut bucket, &rows)
        .unwrap()
        .unwrap();
    assert_eq!(batch.rates[&0].to_bits(), 0x3eea_36e2_eb1c_432c);
    let report = &reports[0];
    assert_eq!(report.records.len(), 2);
    assert_eq!(report.records[0].time.nanos, 500);
    assert_eq!(report.records[0].payment, -37);
    // The binary64 product is -24.999999999999996 before truncation.
    assert_eq!(report.records[1].payment, 24);
    assert_eq!(report.total_payment, -13);
    assert_eq!(report.adjustment.as_ref().unwrap().user, [1; 20]);
    let ch = &ex.dex_registry.get(Pdi::MAIN).unwrap().clearinghouse;
    assert_eq!(ch.funding.accounts[&[1; 20]].cross_balance, 76);
    assert_eq!(
        ch.funding.accounts[&[1; 20]].positions[&0].funding_accumulators,
        [37; 3]
    );
    assert_eq!(
        ch.funding.accounts[&[2; 20]].positions[&0].isolated_balance,
        124
    );
    assert!(ch.funding_samples[&0].is_empty());
    assert!(ex
        .begin_block_and_settle(22, stamp, &mut bucket, &rows)
        .unwrap()
        .is_none());
    assert_eq!(ex.end_block().updated_funding_rates, 0);
}

#[test]
fn residual_fault_stops_at_current_dex_before_sample_reset() {
    use exchange::{
        clearinghouse::leverage_aggregate::{Fault, Row, User},
        clock::ExchangeTime,
        funding_settlement::{DistributionFault, FundingAccount},
        funding_settlement_user::Position,
    };
    let stamp = ExchangeTime::from_words([0xfd0016, 59, 501]).unwrap();
    let empty = BTreeMap::new();
    let exclusions = BTreeSet::new();
    let rows = [
        row(0, 1, &empty, &exclusions),
        row(7, 0, &empty, &exclusions),
    ];
    let key = [1; 20];
    for stop in 0..=2 {
        let (mut ex, mut bucket) = setup();
        for i in 0..2 {
            let ch = &mut ex.dex_registry.get_mut(Pdi(i)).unwrap().clearinghouse;
            ch.oracle_prices = vec![1_000_000];
            ch.funding_samples = BTreeMap::from([(0, vec![0.0002, 0.0004])]);
            for (id, size, margin_mode) in [(1, 3, 0), (2, -2, 1)] {
                let position = Position {
                    size,
                    margin_mode,
                    isolated_balance: 100,
                    funding_accumulators: [0; 3],
                };
                ch.funding.accounts.insert(
                    [id; 20],
                    FundingAccount {
                        cross_balance: 100,
                        positions: BTreeMap::from([(0, position)]),
                    },
                );
            }
            ch.funding.zero_leverage.insert((key, 0));
            let secondary = Row {
                price: 1,
                side_values: [1234; 2],
                side_quantities: [0; 2],
                size: 1,
                leverage: if i == stop { 7 } else { 0 },
            };
            ch.funding.leverage_users.insert(
                key,
                User {
                    assets: BTreeMap::from([(0, secondary)]),
                    aggregate: 1000,
                },
            );
        }
        let result = ex.begin_block_and_settle(21, stamp, &mut bucket, &rows);
        if stop < 2 {
            assert_eq!(
                result.unwrap_err(),
                FundingStop::Settlement {
                    row: Pdi(stop),
                    cause: DistributionFault::Leverage {
                        user: key,
                        asset: 0,
                        cause: Fault::NewLeverageZero,
                    },
                }
            );
        } else {
            let (_, reports) = result.unwrap().unwrap();
            assert_eq!(reports.len(), 2);
            for report in reports {
                assert_eq!(report.records.len(), 2);
                assert_eq!(report.total_payment, -13);
            }
        }
        for i in 0..2 {
            let ch = &ex.dex_registry.get(Pdi(i)).unwrap().clearinghouse;
            assert_eq!(ch.funding_samples[&0].len(), if i < stop { 0 } else { 2 });
            assert_eq!(ch.funding.leverage_users[&key].assets[&0].leverage, 0);
            let accounts = &ch.funding.accounts;
            assert_eq!(
                accounts[&key].cross_balance,
                if i <= stop { 76 } else { 100 }
            );
            assert_eq!(
                accounts[&[2; 20]].positions[&0].isolated_balance,
                if i <= stop { 124 } else { 100 }
            );
        }
    }
}
