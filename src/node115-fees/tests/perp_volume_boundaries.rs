//! Offline replay of the #115 perpetual writer at 0x44896f0.
use node115_assets::qtys::{OverflowKind, RecordingOverflowSink};
use node115_fees::daily_lanes::DailyVolumes;
use node115_fees::fill_settlement::FillQuoteRecord;
use node115_fees::perp_fill::{PerpFillSide, PerpVolume, write_perp_side};
use node115_fees::{
    FeeCell, FeeLedger, FillScaleSource, UserVolumeTotals, compute_fill_fee_triple_from,
};

const DATE: i32 = 20_000;

// RE-004-i3913-fees-review-boundaries/volume.py supplies the full #115
// trees. Compare logical rows and reader outputs independently of Rust's
// internal BTreeMap fanout.
#[test]
fn full_trees_preserve_rows_across_root_splits_and_saturating_updates() {
    let quote = FillQuoteRecord {
        tag: 2,
        debit: 0,
        rebate: 0,
        trial: 0,
        builder: None,
        referral_amount: 0,
        referrer: [0; 20],
    };
    let fill = PerpFillSide {
        side: 1,
        marker: 1,
        date: DATE,
        user: [1; 20],
        token: 0,
        quote: &quote,
        amounts: (9_259_259, 9_259_259, 0),
    };
    for (count, inserted) in [
        (143, (1_781, 9_261_053, 9_261_040)),
        (1_727, (22_373, 9_281_645, 9_281_632)),
    ] {
        for present in [false, true] {
            let mut before = std::collections::BTreeMap::new();
            for i in 0..count {
                let date = DATE - count + i + i32::from(present);
                before.insert(date, (i as u64 + 1, i as u64 + 2));
            }
            if present {
                before.insert(DATE, (u64::MAX - 1, u64::MAX - 2));
            }
            let mut user = PerpVolume {
                days: DailyVolumes::Tree(before.clone()),
                totals: UserVolumeTotals::default(),
                third_total: 0,
            };
            let mut dex = DailyVolumes::Tree(before.clone());
            let mut sink = RecordingOverflowSink::default();
            let mut ledger = FeeLedger::default();
            write_perp_side(&mut ledger, &mut user, &mut dex, &fill, &mut sink).unwrap();
            assert_eq!(
                sink.events,
                vec![OverflowKind::UnsignedAdd; if present { 3 } else { 0 }]
            );
            assert_eq!(ledger, FeeLedger::default());
            let (maker, amount) = if present {
                (u64::MAX - 1, u64::MAX)
            } else {
                (0, 9_259_259)
            };
            for (window, row) in [(&user.days, (maker, amount)), (&dex, (amount, amount))] {
                let DailyVolumes::Tree(rows) = window else {
                    panic!("tree demoted")
                };
                before.insert(DATE, row);
                assert_eq!(rows, &before);
            }
            let date = |n| DATE + 1 - n as i32;
            let (a, b) = user.days.previous_days(14, date, u64::saturating_add);
            let (total, _) = dex.previous_days(14, date, u64::saturating_add);
            let expected = if present {
                (u64::MAX, u64::MAX, u64::MAX)
            } else {
                inserted
            };
            assert_eq!((a, b, total), expected);
        }
    }
}

// Selection -> quote -> ledger and volume -> next day's selection.
// RE-004-i3913-fees-review-boundaries/path.py passes the first target
// quote's 0x88 bytes into the writer and reads back both windows.
#[test]
fn a_maker_fill_earns_the_next_days_rebate() {
    use node115_fees::selection::{
        FeeState, MmRow, TierTables, VipRow, quote_standard_perp, select_state,
    };

    let base = [0.00045, 0.00015, 0.0007, 0.0004];
    let tiers = TierTables {
        base,
        vip: &[VipRow {
            rates: [0.0004, 0.00012, 0.0006, 0.0003],
            ntl_cutoff: 100_000,
            staking_keep_frac_for_referrer: 0.25,
        }],
        mm: &[MmRow {
            maker_fraction_cutoff: 0.75,
            add: -0.00001,
        }],
        stake: &[],
    };
    let history = |first| {
        DailyVolumes::Ring([(DATE - 14, (first, 0)), (DATE - 1, (11, 0)), (DATE, (0, 0))].into())
    };
    let mut user = PerpVolume {
        days: history(0),
        totals: UserVolumeTotals::default(),
        third_total: 0,
    };
    let mut dex = history(7);
    let mut sink = RecordingOverflowSink::default();
    let mut ledger = FeeLedger::default();
    let mut state = FeeState::default_for(base);
    let notional = 123_456_789_000;
    let who = [0x16; 20];
    for (today, maker, exchange, debit, rebate) in [
        (DATE, 11, 18, 14_814_814, 0),
        (DATE + 1, 9_259_270, 9_259_270, 0, 1_234_567),
    ] {
        let date = |n| today - n as i32;
        let lanes = user.days.previous_days(14, date, u64::saturating_add);
        let total = dex.previous_days(14, date, u64::saturating_add).0;
        assert_eq!((lanes, total), ((maker, 0), exchange));
        state = select_state(&tiers, lanes, total, 0.0, &state, &mut sink).unwrap();
        let quote = quote_standard_perp(state.rates[1], 0.0, notional).unwrap();
        assert_eq!((quote.debit, quote.rebate), (debit, rebate));
        if today == DATE {
            let fill = PerpFillSide {
                side: 1,
                marker: 0,
                user: who,
                token: 0,
                date: today,
                quote: &FillQuoteRecord {
                    tag: 0,
                    debit: quote.debit,
                    rebate: quote.rebate,
                    trial: 0,
                    builder: None,
                    referral_amount: 0,
                    referrer: [0; 20],
                },
                amounts: compute_fill_fee_triple_from(notional, 0.75, FillScaleSource::Main),
            };
            write_perp_side(&mut ledger, &mut user, &mut dex, &fill, &mut sink).unwrap();
        }
    }
    let cell = FeeCell {
        extra_credit: 9_259_259,
        ..FeeCell::default()
    };
    assert_eq!(ledger.primary_cells, [((who, 0), cell)].into());
    assert!(ledger.secondary_credits.is_empty());
    assert!(sink.events.is_empty());
}
