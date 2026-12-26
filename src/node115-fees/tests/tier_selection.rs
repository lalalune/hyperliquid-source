//! RE-004 #3913: node #115 tier/window selection composed with the standard perp quote.
//! Expected values follow the instruction semantics recorded in
//! `research/work-items/RE-004-node115-fee-tier-selection-115`; its `verify.py` recomputes
//! the boundary numbers with IEEE binary64 arithmetic from the pinned constants.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

use node115_assets::qtys::{OverflowKind, RecordingOverflowSink};
use node115_fees::lifecycle::{FeeLifecycleError, FeeLifecycleTracker, UserRewardEntry};
use node115_fees::selection::{
    AccountWindows, FeeState, FeeStateMap, MmRow, SPECIAL_USERS, SelectionRefusal, StakeRow,
    TierTables, VipRow, WINDOW_DAYS, account_volume, aggregate_accounts, credited_lane,
    current_state, exchange_volume, mm_index, mm_threshold, native_min, quote_standard_perp,
    rolling_window, select_state, stake_discount, stake_level_bps, tier_perps, vip_index,
};
use node115_fees::tiers::{BaseFeeRates, FeeSchedule, MmFeeTier, StakeDiscountTier, VipFeeTier};

const BASE: [f64; 4] = [0.00045, 0.00015, 0.0007, 0.0004];
const NTL: u64 = 1_234_567_891;
const USER: [u8; 20] = [0x11; 20];
const SUB: [u8; 20] = [0x22; 20];

fn vip() -> [VipRow; 1] {
    [VipRow {
        rates: [0.0004, 0.00012, 0.0006, 0.0003],
        // Floor division admits 500_000_000 although 500_000_000 * 10_000 < cutoff.
        ntl_cutoff: 5_000_000_009_999,
        staking_keep_frac_for_referrer: 0.25,
    }]
}

fn tables<'a>(vip: &'a [VipRow], mm: &'a [MmRow], stake: &'a [StakeRow]) -> TierTables<'a> {
    TierTables {
        base: BASE,
        vip,
        mm,
        stake,
    }
}

#[test]
fn window_excludes_today_and_stops_after_day_fourteen() {
    let today = 739_000;
    let rows: BTreeMap<i32, (u64, u64)> = [
        (today, (1 << 40, 1 << 40)),
        (today - 1, (5, 7)),
        (today - 14, (u64::MAX - 4, 1)),
        (today - 15, (1 << 41, 1 << 41)),
    ]
    .into();
    let mut sink = RecordingOverflowSink::default();
    assert_eq!(
        rolling_window(&rows, today, WINDOW_DAYS, &mut sink),
        Ok((u64::MAX, 8))
    );
    assert_eq!(sink.events, vec![OverflowKind::UnsignedAdd]);
    let mut sink = RecordingOverflowSink::default();
    assert_eq!(rolling_window(&rows, today, 0, &mut sink), Ok((0, 0)));
    assert!(rolling_window(&rows, i32::MIN + 3, WINDOW_DAYS, &mut sink).is_err());
}

#[test]
fn accounts_double_spot_then_add_perps_and_sub_accounts() {
    let mut sink = RecordingOverflowSink::default();
    let acct = AccountWindows {
        spot: (3, 1 << 63),
        perps: vec![(4, 0), (5, 1)],
    };
    assert_eq!(account_volume(&acct, true, &mut sink), (15, u64::MAX));
    assert_eq!(sink.events, vec![OverflowKind::UnsignedAdd; 2]);
    assert_eq!(account_volume(&acct, false, &mut sink), (12, (1 << 63) + 1));
    let mut sink = RecordingOverflowSink::default();
    assert_eq!(
        aggregate_accounts(&[(1, 2), (3, u64::MAX)], &mut sink),
        (4, u64::MAX)
    );
    assert_eq!(sink.events, vec![OverflowKind::UnsignedAdd]);
    let mut sink = RecordingOverflowSink::default();
    assert_eq!(exchange_volume(3, true, &[4, 5], &mut sink), 15);
    assert_eq!(exchange_volume(1 << 63, true, &[], &mut sink), u64::MAX);
    assert_eq!(
        exchange_volume(6, false, &[4, u64::MAX], &mut sink),
        u64::MAX
    );
    assert_eq!(sink.events, vec![OverflowKind::UnsignedAdd; 2]);
}

#[test]
fn vip_selection_scans_from_the_end_even_for_unsorted_stored_rows() {
    // Exercise the selector, independently of admission of a new schedule.
    let rows = [
        VipRow {
            ntl_cutoff: 200_000,
            staking_keep_frac_for_referrer: 0.9,
            ..vip()[0]
        },
        VipRow {
            ntl_cutoff: 100_000,
            rates: [0.0003, 0.00006, 0.0005, 0.0002],
            staking_keep_frac_for_referrer: 0.5,
        },
    ];
    let mut sink = RecordingOverflowSink::default();
    let state = select_state(
        &tables(&rows, &[], &[]),
        (8, 7),
        0,
        0.0,
        &FeeState::default_for(BASE),
        &mut sink,
    )
    .unwrap();
    assert_eq!(state.rates, rows[1].rates);
    assert_eq!(state.factor, 0.5);
    assert!(sink.events.is_empty());
}

#[test]
fn vip_floor_division_reaches_the_taker_and_maker_debits() {
    let vip = vip();
    let t = tables(&vip, &[], &[]);
    let mut map = FeeStateMap {
        base: BASE,
        ..Default::default()
    };
    let mut sink = RecordingOverflowSink::default();

    // Exactly the floored cutoff: an exact rational comparison would reject this total.
    assert_eq!(vip_index(&vip, 500_000_000), Some(0));
    assert_eq!(vip_index(&vip, 499_999_999), None);
    let state = select_state(
        &t,
        (300_000_000, 200_000_000),
        0,
        0.0,
        &map.current(&USER),
        &mut sink,
    )
    .unwrap();
    assert_eq!(state.rates, vip[0].rates);
    assert_eq!(state.factor, 0.25);
    assert_eq!(map.apply_user(USER, &[SUB], state), vec![SUB, USER]);

    let taker = quote_standard_perp(map.perp_rate(&USER, true), 0.0, NTL).unwrap();
    let maker = quote_standard_perp(map.perp_rate(&SUB, false), 0.0, NTL).unwrap();
    assert_eq!((taker.debit, taker.rebate), (493_827, 0));
    assert_eq!((maker.debit, maker.rebate), (148_148, 0));
    assert_eq!(taker.net_charge(), Some(493_827));

    // One unit below keeps the base rates, which equal the default state: nothing is emitted.
    let mut fresh = FeeStateMap {
        base: BASE,
        ..Default::default()
    };
    let below = select_state(
        &t,
        (299_999_999, 200_000_000),
        0,
        0.0,
        &fresh.current(&USER),
        &mut sink,
    )
    .unwrap();
    assert!(fresh.apply_user(USER, &[], below).is_empty());
    let base_taker = quote_standard_perp(fresh.perp_rate(&USER, true), 0.0, NTL).unwrap();
    assert_eq!(base_taker.debit, 555_555);
    assert!(sink.events.is_empty());

    // A saturated total reports once and selects the last row.
    let over = select_state(&t, (u64::MAX, 1), 0, 0.0, &fresh.current(&USER), &mut sink).unwrap();
    assert_eq!(over.rates, vip[0].rates);
    assert_eq!(sink.events, vec![OverflowKind::UnsignedAdd]);
}

#[test]
fn mm_threshold_truncates_rounded_products_and_reaches_the_rebate() {
    // 0.005 * 1_000_000_001 = 5_000_000.005 truncates, so a 0.0049999999 share qualifies.
    let exchange = 1_000_000_001;
    assert_eq!(mm_threshold(0.005, exchange), 5_000_000);
    // The exchange lane converts to 2^53 before the product.
    assert_eq!(mm_threshold(1.0, (1 << 53) + 1), 1 << 53);
    assert_eq!(mm_threshold(0.005, (1 << 53) + 1), 45_035_996_273_704);
    assert_eq!(mm_threshold(1e300, 1), u64::MAX);
    assert_eq!(mm_threshold(f64::MAX, 2), 0);
    assert_eq!(mm_threshold(f64::INFINITY, exchange), 0);
    assert_eq!(mm_threshold(f64::NAN, exchange), 0);
    assert_eq!(mm_threshold(-0.5, exchange), 0);
    let mm = [MmRow {
        maker_fraction_cutoff: 0.005,
        add: -0.00001,
    }];
    let t = tables(&[], &mm, &[]);
    let mut map = FeeStateMap {
        base: BASE,
        ..Default::default()
    };
    let mut sink = RecordingOverflowSink::default();

    let state = select_state(
        &t,
        (5_000_000, 0),
        exchange,
        0.0,
        &map.current(&USER),
        &mut sink,
    )
    .unwrap();
    assert_eq!(state.rates, [BASE[0], -0.00001, BASE[2], -0.00001]);
    assert!(map.update(USER, state));
    let maker = quote_standard_perp(map.perp_rate(&USER, false), 0.0, NTL).unwrap();
    assert_eq!((maker.fee, maker.debit, maker.rebate), (-12_345, 0, 12_345));
    assert_eq!(maker.net_charge(), Some(-12_345));
    let taker = quote_standard_perp(map.perp_rate(&USER, true), 0.0, NTL).unwrap();
    assert_eq!(taker.debit, 555_555);

    // Lane 1 does not count toward the MM share.
    let short = select_state(
        &t,
        (4_999_999, u64::MAX / 2),
        exchange,
        0.0,
        &FeeState::default_for(BASE),
        &mut sink,
    )
    .unwrap();
    assert_eq!(short.rates, BASE);
    let base_maker = quote_standard_perp(short.rates[1], 0.0, NTL).unwrap();
    assert_eq!(base_maker.net_charge(), Some(185_185));
    assert!(sink.events.is_empty());
}

#[test]
fn stake_discount_scales_positive_rates_only() {
    let stake = [
        StakeRow {
            bps_of_max_supply_staked: 10.0,
            discount: 0.05,
        },
        StakeRow {
            bps_of_max_supply_staked: f64::NAN,
            discount: 0.07,
        },
        StakeRow {
            bps_of_max_supply_staked: 100.0,
            discount: 0.1,
        },
        StakeRow {
            bps_of_max_supply_staked: 1_000.0,
            discount: 0.2,
        },
    ];
    assert_eq!(stake_discount(&stake, 150.0), 0.1);
    assert_eq!(stake_discount(&stake, 50.0), 0.07);
    assert_eq!(stake_discount(&stake, 5.0), 0.0);
    assert_eq!(stake_discount(&[], 5.0), 0.0);
    let mm = [MmRow {
        maker_fraction_cutoff: 0.0,
        add: -0.00001,
    }];
    let t = tables(&[], &mm, &stake);
    let mut sink = RecordingOverflowSink::default();
    let state = select_state(
        &t,
        (0, 0),
        0,
        150.0,
        &FeeState::default_for(BASE),
        &mut sink,
    )
    .unwrap();
    assert_eq!(
        state.rates,
        [0.00045 * 0.9, -0.00001, 0.0007 * 0.9, -0.00001]
    );
    assert_eq!(state.level, 150.0);
    let taker = quote_standard_perp(state.rates[0], 0.0, NTL).unwrap();
    assert_eq!(taker.debit, 499_999);
    assert_eq!(stake_level_bps(1, 3), 3_333.333_333_333_333);
    assert_eq!(
        stake_level_bps(u64::MAX, 100_000_000_000_000_000),
        1_844_674.407_370_955_2
    );
    assert_eq!(stake_level_bps(5, 0), 0.0);
}

#[test]
fn special_users_use_zero_state_and_zero_rates() {
    let mut map = FeeStateMap {
        base: BASE,
        ..Default::default()
    };
    for user in SPECIAL_USERS {
        let current = map.current(&user);
        assert_eq!(
            (current.rates, current.level, current.factor),
            ([0.0; 4], 0.0, 0.0)
        );
        assert_eq!(map.perp_rate(&user, true), 0.0);
        assert!(map.update(user, FeeState::default_for(BASE)));
        assert_eq!(map.perp_rate(&user, false), 0.0);
        let quote = quote_standard_perp(map.perp_rate(&user, true), 0.5, NTL).unwrap();
        assert_eq!(quote.net_charge(), Some(0));
    }
}

#[test]
fn min_blend_follows_the_native_nan_and_zero_order() {
    assert_eq!(native_min(f64::NAN, 0.1), 0.1);
    assert_eq!(native_min(0.1, f64::NAN), 0.1);
    assert!(native_min(0.0, -0.0).is_sign_positive());
    assert!(native_min(-0.0, 0.0).is_sign_negative());
}

#[test]
fn trial_states_are_refused_and_nan_always_differs() {
    let vip = vip();
    let t = tables(&vip, &[], &[]);
    let trial = FeeState {
        trial: Some((NonZeroU32::new(1).unwrap(), [0.0; 8])),
        ..FeeState::default_for(BASE)
    };
    let mut sink = RecordingOverflowSink::default();
    assert_eq!(
        select_state(&t, (0, 0), 0, 0.0, &trial, &mut sink),
        Err(SelectionRefusal::ActiveTrial)
    );
    let nan = FeeState {
        level: f64::NAN,
        ..FeeState::default_for(BASE)
    };
    assert!(nan.differs_from(&nan));
    assert!(!FeeState::default_for(BASE).differs_from(&FeeState::default_for(BASE)));
}

#[test]
fn standard_quote_edges() {
    assert_eq!(
        quote_standard_perp(0.0004, 0.04, NTL).unwrap().debit,
        474_074
    );
    assert_eq!(
        quote_standard_perp(-0.00001, 0.04, NTL).unwrap().rebate,
        12_345
    );
    assert_eq!(quote_standard_perp(f64::INFINITY, 0.0, NTL).unwrap().fee, 0);
    assert_eq!(quote_standard_perp(-1e300, 0.0, NTL).unwrap().fee, 0);
    assert_eq!(
        quote_standard_perp(1.0, 0.0, i64::MAX as u64)
            .unwrap()
            .debit,
        i64::MAX as u64
    );
    let min = quote_standard_perp(-1.0, 0.0, i64::MAX as u64).unwrap();
    assert_eq!((min.fee, min.rebate), (i64::MIN, 1 << 63));
    assert_eq!(min.net_charge(), None);
    assert_eq!(quote_standard_perp(0.0004, 0.0, 1 << 63), None);
}

/// The cases `reader.py` runs through the interpreted bytes of `0x3c18260`.
#[test]
fn lifecycle_reader_returns_the_active_record_as_stored() {
    let schedule = FeeSchedule {
        rates: BaseFeeRates {
            perp_cross: BASE[0],
            perp_add: BASE[1],
            spot_cross: BASE[2],
            spot_add: BASE[3],
        },
        vip_tiers: Vec::new(),
        mm_tiers: Vec::new(),
        referral_discount: 0.04,
        referrer_keep: 0.1,
        destination: [0; 20],
        extra_destination_fractions: Vec::new(),
        stake_discount_tiers: Vec::new(),
        weigh_spot_volume_double: false,
    };
    let mut tracker = FeeLifecycleTracker::new(schedule, 3_600_000);
    let read = |tracker: &FeeLifecycleTracker, user: &[u8; 20]| {
        let state = tracker.user_fee_state(user);
        let r = state.rates;
        (
            [r.perp_cross, r.perp_add, r.spot_cross, r.spot_add].map(f64::to_bits),
            state.fee_scale.to_bits(),
        )
    };
    let base = (BASE.map(f64::to_bits), 1.0_f64.to_bits());
    let stored = FeeState {
        rates: [0.0004, -0.00001, 0.0007, -0.00001],
        level: 10_000.0 / 3.0,
        trial: None,
        factor: 0.75,
    };

    // Absent, and present but inactive (referral data only): the base default.
    assert_eq!(read(&tracker, &USER), base);
    tracker.user_states.entry(USER).or_default().referrer = Some(SUB);
    assert_eq!(read(&tracker, &USER), base);
    // Active: rates and factor as stored (the previous model returned base rates and 1.0).
    tracker.record_fee_state(USER, stored);
    assert_eq!(
        read(&tracker, &USER),
        (stored.rates.map(f64::to_bits), 0.75_f64.to_bits())
    );
    // The special users read as zero before any lookup, even with a stored record.
    for user in SPECIAL_USERS {
        tracker.record_fee_state(user, stored);
        assert_eq!(read(&tracker, &user), ([0; 4], 0));
    }
    let mut near = [0xff; 20];
    near[19] = 0xfe;
    assert_eq!(read(&tracker, &near), base);
    // Stored NaN, infinity and signed zero are copied bit for bit.
    let odd = FeeState {
        rates: [f64::NAN, -0.0, f64::INFINITY, -1e-300],
        level: f64::NAN,
        trial: None,
        factor: -0.0,
    };
    tracker.record_fee_state([0x33; 20], odd);
    assert_eq!(
        read(&tracker, &[0x33; 20]),
        (odd.rates.map(f64::to_bits), (-0.0_f64).to_bits())
    );
    // A stored trial part is returned with the record.
    let trial = FeeState {
        trial: Some((
            NonZeroU32::new(20_250).unwrap(),
            [1, 2, 3, 4, 5, 6, 7, 8].map(|i| 0.0001 * f64::from(i)),
        )),
        ..stored
    };
    assert_eq!(current_state(BASE, &USER, Some(&trial)), trial);
    let map = FeeStateMap {
        base: BASE,
        states: BTreeMap::from([(USER, stored)]),
    };
    assert_eq!(map.current(&USER), stored);

    // Selection to reader to quote: the floored VIP cutoff now reaches the taker debit.
    let vip = vip();
    let selected = select_state(
        &tables(&vip, &[], &[]),
        (300_000_000, 200_000_000),
        0,
        0.0,
        &FeeState::default_for(BASE),
        &mut RecordingOverflowSink::default(),
    )
    .unwrap();
    tracker.record_fee_state(USER, selected);
    let state = tracker.user_fee_state(&USER);
    assert_eq!(state.fee_scale, 0.25);
    let taker = quote_standard_perp(state.rates.perp_cross, 0.0, NTL).unwrap();
    assert_eq!((taker.debit, taker.rebate), (493_827, 0));
}

/// The cases `selection_emu.py` interprets through `0x54c2af0` and `0x54c4510`: a key of the
/// `+0x3ca0` index (one-key or hashed) gets no records and no selection; a near key, an empty
/// index or a miss selects the floored VIP row; one unit below the floor emits nothing.
#[test]
fn indexed_users_get_no_records_before_selection() {
    let vip = vip();
    let t = tables(&vip, &[], &[]);
    let mut near = USER;
    near[19] = 0x12;
    let (a, b) = ([0x44; 20], [0x55; 20]);
    let floor = (300_000_000, 200_000_000);
    let cases = [
        (vec![], floor, 1),
        (vec![USER], floor, 0),
        (vec![near], floor, 1),
        (vec![a, USER, b], floor, 0),
        (vec![a, near, b], floor, 1),
        (vec![], (299_999_999, 200_000_000), 0),
    ];
    for (keys, lanes, records) in cases {
        let index: BTreeSet<[u8; 20]> = keys.iter().copied().collect();
        let mut map = FeeStateMap {
            base: BASE,
            ..Default::default()
        };
        let mut sink = RecordingOverflowSink::default();
        let mut selected = false;
        let emitted = map
            .select_user(USER, &[], &index, |old| {
                selected = true;
                select_state(&t, lanes, 0, 0.0, old, &mut sink)
            })
            .unwrap();
        assert_eq!(emitted.len(), records, "{keys:?}");
        assert_eq!(selected, !index.contains(&USER), "{keys:?}");
        let taker = quote_standard_perp(map.perp_rate(&USER, true), 0.0, NTL).unwrap();
        if records == 1 {
            let state = map.current(&USER);
            assert_eq!(
                (state.rates, state.level, state.factor),
                (vip[0].rates, 0.0, 0.25)
            );
            assert_eq!(taker.debit, 493_827);
        } else {
            assert!(map.states.is_empty());
            assert_eq!(taker.debit, 555_555);
        }
    }
}

/// The scan cases `selection_emu.py` interprets through `0x54c2af0` and `0x54c4510`. VIP and MM
/// rows are searched from the last row (a forward first match picks factor 0.9 and add -1e-6),
/// and a stake threshold equal to the level keeps its row (an inclusive stop gives 0.05 at level
/// 100 and 0.0 at level 10). Every blend (`0x54c4360..0x54c44d5` for the four VIP lanes,
/// `0x54c34d0..0x54c3534` for the MM add on lanes 1 and 3) stores
/// `cmpunord(current) ? tier : minsd(tier, current)`. The six blend rows pin both branches on
/// every blended lane: a tier value above the current lane keeps the current lane, a NaN tier
/// rate keeps lanes 0 and 2, and a NaN base lane takes the VIP rate (all four lanes) or the MM
/// add (lanes 1 and 3). Replacement gives `(4e-4, 2e-4, 6e-4, 5e-4)`, `-1e-4` or lanes 0 and 2
/// of `(5e-4, 1e-4, 8e-4, 3e-4)`; a blend without the NaN test leaves the NaN lane.
#[test]
fn scans_follow_the_interpreted_selection() {
    let default = FeeState::default_for(BASE);
    let mut sink = RecordingOverflowSink::default();

    let vip = [
        VipRow {
            rates: [0.0004, 0.00012, 0.0006, 0.0003],
            ntl_cutoff: 0,
            staking_keep_frac_for_referrer: 0.9,
        },
        VipRow {
            rates: [0.0003, 0.00006, 0.0005, 0.0002],
            ntl_cutoff: 5_000_000_000_000,
            staking_keep_frac_for_referrer: 0.5,
        },
    ];
    let t = tables(&vip, &[], &[]);
    assert_eq!(vip_index(&vip, 500_000_000), Some(1));
    assert_eq!(vip_index(&vip, 499_999_999), Some(0));
    for (lanes, row) in [
        ((300_000_000, 200_000_000), 1),
        ((300_000_000, 199_999_999), 0),
    ] {
        let state = select_state(&t, lanes, 0, 0.0, &default, &mut sink).unwrap();
        assert_eq!(
            (state.rates, state.factor),
            (vip[row].rates, vip[row].staking_keep_frac_for_referrer)
        );
    }

    let mm = [
        MmRow {
            maker_fraction_cutoff: 0.001,
            add: -1e-6,
        },
        MmRow {
            maker_fraction_cutoff: 0.005,
            add: -1e-5,
        },
    ];
    let t = tables(&[], &mm, &[]);
    let exchange = 1_000_000_000;
    assert_eq!(mm_index(&mm, 6_000_000, exchange), Some(1));
    assert_eq!(mm_index(&mm, 2_000_000, exchange), Some(0));
    assert_eq!(mm_index(&mm, 999_999, exchange), None);
    for (lane0, add) in [(6_000_000, -1e-5), (2_000_000, -1e-6)] {
        let state = select_state(&t, (lane0, 0), exchange, 0.0, &default, &mut sink).unwrap();
        assert_eq!(state.rates, [BASE[0], add, BASE[2], add]);
    }
    let mut map = FeeStateMap {
        base: BASE,
        ..Default::default()
    };
    let below = select_state(&t, (999_999, 0), exchange, 0.0, &default, &mut sink).unwrap();
    assert!(!map.update(USER, below));

    // VIP lanes 1 and 3, then 0 and 2, above the base keep the base; an MM add above the VIP
    // add keeps it; NaN VIP rates keep the base; a NaN base lane takes the VIP rate or MM add.
    let vip_row = |rates| VipRow {
        rates,
        ntl_cutoff: 0,
        staking_keep_frac_for_referrer: 0.9,
    };
    let mixed = [vip_row([0.0004, 0.0002, 0.0006, 0.0005])];
    let low_add = [vip_row([0.0004, -0.0002, 0.0006, -0.0002])];
    let above_even = [vip_row([0.0005, 0.0001, 0.0008, 0.0003])];
    let nan_even = [vip_row([f64::NAN, 0.0001, f64::NAN, 0.0003])];
    let plain = [vip_row([0.0004, 0.00012, 0.0006, 0.0003])];
    let mm_above = [MmRow {
        maker_fraction_cutoff: 0.005,
        add: -0.0001,
    }];
    let vip_lanes = (300_000_000, 200_000_000);
    let kept_even = [BASE[0], 0.0001, BASE[2], 0.0003];
    let nan_odd = [BASE[0], f64::NAN, BASE[2], f64::NAN];
    let mm_rates = [BASE[0], -0.0001, BASE[2], -0.0001];
    for (base, vip, mm, lanes, exchange, rates, factor) in [
        (
            BASE,
            &mixed[..],
            &[][..],
            vip_lanes,
            0,
            [0.0004, BASE[1], 0.0006, BASE[3]],
            0.9,
        ),
        (
            BASE,
            &low_add[..],
            &mm_above[..],
            (6_000_000, 0),
            exchange,
            low_add[0].rates,
            0.9,
        ),
        (BASE, &above_even[..], &[][..], vip_lanes, 0, kept_even, 0.9),
        (BASE, &nan_even[..], &[][..], vip_lanes, 0, kept_even, 0.9),
        (
            [f64::NAN; 4],
            &plain[..],
            &[][..],
            vip_lanes,
            0,
            plain[0].rates,
            0.9,
        ),
        (
            nan_odd,
            &[][..],
            &mm_above[..],
            (6_000_000, 0),
            exchange,
            mm_rates,
            1.0,
        ),
    ] {
        let t = TierTables {
            base,
            ..tables(vip, mm, &[])
        };
        let state = select_state(&t, lanes, exchange, 0.0, &default, &mut sink).unwrap();
        assert_eq!(
            (state.rates, state.level, state.factor),
            (rates, 0.0, factor)
        );
    }

    let rows = |pairs: &[(f64, f64)]| -> Vec<StakeRow> {
        pairs
            .iter()
            .map(|&(bps_of_max_supply_staked, discount)| StakeRow {
                bps_of_max_supply_staked,
                discount,
            })
            .collect()
    };
    let stake = rows(&[(10.0, 0.05), (100.0, 0.1), (1_000.0, 0.2)]);
    let stake_nan = rows(&[(10.0, 0.05), (f64::NAN, 0.07), (100.0, 0.1), (1_000.0, 0.2)]);
    assert_eq!(stake_level_bps(100, 10_000), 100.0);
    assert_eq!(stake_level_bps(10, 10_000), 10.0);
    for (table, staked, discount) in [
        (&stake, 100, 0.1),
        (&stake_nan, 100, 0.1),
        (&stake_nan, 10, 0.07),
    ] {
        let level = stake_level_bps(staked, 10_000);
        assert_eq!(stake_discount(table, level), discount);
        let state = select_state(
            &tables(&[], &[], table),
            (0, 0),
            0,
            level,
            &default,
            &mut sink,
        )
        .unwrap();
        assert_eq!(state.rates, BASE.map(|rate| rate * (1.0 - discount)));
        assert_eq!((state.level, state.factor), (level, 1.0));
    }
    let taker = quote_standard_perp(BASE[0] * (1.0 - 0.1), 0.0, NTL).unwrap();
    assert_eq!((taker.debit, taker.rebate), (499_999, 0));
    assert!(sink.events.is_empty());
}

/// `0x3c18390` reads the caller's record (rates, level, trial date, factor at `0x3c18471`, or
/// factor 1.0 from `0x4592b0` without one) and writes the trial into the same record for each
/// linked user and the caller, keeping that factor (`movsd [rax+0x78]` at `0x3c18916` and
/// `0x3c18a46`). A record written later without a trial date replaces it. The level scan is
/// the one at `0x3c18708..0x3c1874f`: a NaN threshold does not stop it.
#[test]
fn trials_are_stored_in_the_record_with_the_original_factor() {
    let rates = |[perp_cross, perp_add, spot_cross, spot_add]: [f64; 4]| BaseFeeRates {
        perp_cross,
        perp_add,
        spot_cross,
        spot_add,
    };
    let requested = [0.0004, -0.00001, 0.0006, -0.00001];
    let schedule = FeeSchedule {
        rates: rates(BASE),
        vip_tiers: vec![VipFeeTier {
            ntl_cutoff: 0,
            cross: requested[0],
            add: requested[1],
            spot_cross: requested[2],
            spot_add: requested[3],
            tail: 1.0,
        }],
        mm_tiers: Vec::new(),
        referral_discount: 0.04,
        referrer_keep: 0.1,
        destination: [0; 20],
        extra_destination_fractions: Vec::new(),
        stake_discount_tiers: [(10.0, 0.05), (f64::NAN, 0.07), (100.0, 0.1)]
            .map(|(bps_of_max_supply_staked, discount)| StakeDiscountTier {
                bps_of_max_supply_staked,
                discount,
            })
            .to_vec(),
        weigh_spot_volume_double: false,
    };
    let mut tracker = FeeLifecycleTracker::new(schedule, 3_600_000);
    let selected = FeeState {
        rates: BASE,
        level: 10.0,
        trial: None,
        factor: 0.25,
    };
    tracker.record_fee_state(USER, selected);
    tracker.record_fee_state(
        SUB,
        FeeState {
            factor: 0.5,
            ..selected
        },
    );

    let trial = tracker
        .start_fee_trial(USER, rates(requested), 20_000, &[SUB])
        .unwrap();
    // Level 10 passes the NaN row and stops at 100: discount 0.07, not 0.05.
    let multiplier = 1.0 - 0.07;
    let active = [
        requested[0] * multiplier,
        requested[1],
        requested[2] * multiplier,
        requested[3],
    ];
    let mut words = [0.0; 8];
    words[..4].copy_from_slice(&requested);
    words[4..].copy_from_slice(&BASE);
    let stored = FeeState {
        rates: active,
        level: 10.0,
        trial: Some((NonZeroU32::new(20_014).unwrap(), words)),
        factor: 0.25,
    };
    for user in [USER, SUB] {
        assert_eq!(tracker.user_states[&user].fee_state, Some(stored));
        let state = tracker.user_fee_state(&user);
        assert_eq!(state.rates, rates(active));
        assert_eq!(state.fee_scale, 0.25);
        assert_eq!(state.active_trial, Some(trial));
    }
    assert_eq!(trial.requested_rates, rates(requested));
    assert_eq!(trial.previous_rates, rates(BASE));
    assert_eq!(trial.end_day, 20_014);
    assert_eq!(
        tracker.start_fee_trial(USER, rates(requested), 20_001, &[]),
        Err(FeeLifecycleError::FeeTrialAlreadyStarted)
    );

    // A record without a trial date ends the trial.
    tracker.record_fee_state(
        USER,
        FeeState {
            factor: 0.5,
            ..selected
        },
    );
    let state = tracker.user_fee_state(&USER);
    assert_eq!((state.rates, state.fee_scale), (rates(BASE), 0.5));
    assert_eq!(state.active_trial, None);

    // Without a record: base rates, level 0 (no discount) and factor 1.0.
    let other = [0x44; 20];
    tracker
        .start_fee_trial(other, rates(requested), 20_000, &[])
        .unwrap();
    let state = tracker.user_fee_state(&other);
    assert_eq!((state.rates, state.fee_scale), (rates(requested), 1.0));
}

/// Cases of `research/work-items/RE-004-node115-fee-trial-gate-115`: its `verify.py` interprets
/// `start_fee_trial` (`0x3c18390..0x3c18a7e`) from entry to return on each one and writes the
/// status word and the value it stores. The 0x14b gate (`0x3c187bb..0x3c187eb`) refuses unless
/// some lane has `maxpd(current - adjusted, 0.0) != 0.0`: a user who already holds the requested
/// tuple is refused, one ulp in any lane passes, and a NaN difference never passes.
const TRIAL_GATE_CASES: &str =
    include_str!("../../../research/work-items/RE-004-node115-fee-trial-gate-115/cases.tsv");

#[test]
fn trial_gate_matches_the_interpreted_0x3c18390_cases() {
    let float = |hex: &str| f64::from_bits(u64::from_str_radix(hex, 16).unwrap());
    let floats = |hexes: &[&str]| -> Vec<f64> { hexes.iter().map(|hex| float(hex)).collect() };
    let lanes = |v: &[f64]| BaseFeeRates {
        perp_cross: v[0],
        perp_add: v[1],
        spot_cross: v[2],
        spot_add: v[3],
    };
    let to_bits = |v: &[f64]| -> Vec<u64> { v.iter().map(|x| x.to_bits()).collect() };
    let mut schedule = FeeSchedule {
        rates: lanes(&[0.0; 4]),
        vip_tiers: Vec::new(),
        mm_tiers: Vec::new(),
        referral_discount: 0.0,
        referrer_keep: 0.0,
        destination: [0; 20],
        extra_destination_fractions: Vec::new(),
        stake_discount_tiers: Vec::new(),
        weigh_spot_volume_double: false,
    };
    let mut cases = Vec::new();
    for line in TRIAL_GATE_CASES
        .lines()
        .filter(|line| !line.starts_with('#'))
    {
        let f: Vec<&str> = line.split('\t').collect();
        match f[0] {
            "base" => schedule.rates = lanes(&floats(&f[1..5])),
            "vip" => {
                let r = floats(&f[1..5]);
                schedule.vip_tiers.push(VipFeeTier {
                    ntl_cutoff: f[5].parse().unwrap(),
                    cross: r[0],
                    add: r[1],
                    spot_cross: r[2],
                    spot_add: r[3],
                    tail: float(f[6]),
                });
            }
            "mm" => schedule.mm_tiers.push(MmFeeTier {
                maker_fraction_cutoff: float(f[1]),
                add: float(f[2]),
            }),
            "stake" => schedule.stake_discount_tiers.push(StakeDiscountTier {
                bps_of_max_supply_staked: float(f[1]),
                discount: float(f[2]),
            }),
            "case" => cases.push(f),
            other => panic!("unknown row {other}"),
        }
    }
    assert_eq!(cases.len(), 23);
    // The review boundary: the record already holds the requested VIP tuple at level 0. Lane 1
    // alone passing pins `shufps 0x88` at `0x3c187d9` (immediate 0x80 drops lane 1).
    let pinned = [
        ("equal rates at level 0 refuse", "14b"),
        ("lane 0 one ulp above passes", "1a2"),
        ("lane 3 one ulp above passes", "1a2"),
        ("lane 1 one ulp below refuses", "14b"),
        ("lane 1 one ulp above passes", "1a2"),
        ("NaN current rates refuse", "14b"),
    ];
    for (label, status) in pinned {
        assert!(
            cases.iter().any(|f| f[1] == label && f[18] == status),
            "{label}"
        );
    }
    for f in cases {
        let label = f[1];
        let user: [u8; 20] =
            core::array::from_fn(|i| u8::from_str_radix(&f[2][2 * i..2 * i + 2], 16).unwrap());
        let mut tracker = FeeLifecycleTracker::new(schedule.clone(), 3_600_000);
        tracker.trials_disabled = f[3] == "1";
        if f[4] != "-" {
            let state = tracker.user_states.entry(user).or_default();
            let last: u32 = f[12].parse().unwrap();
            state.last_trial_end_day = (last != 0).then_some(last);
            if f[4] == "1" {
                let rates = floats(&f[5..9]);
                let date: u32 = f[10].parse().unwrap();
                state.fee_state = Some(FeeState {
                    rates: [rates[0], rates[1], rates[2], rates[3]],
                    level: float(f[9]),
                    trial: NonZeroU32::new(date).map(|date| (date, [0.0; 8])),
                    factor: float(f[11]),
                });
            }
        }
        let before = format!("{:?}", tracker.user_states);
        let requested = lanes(&floats(&f[13..17]));
        let today: u32 = f[17].parse().unwrap();
        let status = u16::from_str_radix(f[18], 16).unwrap();
        let result = tracker.start_fee_trial(user, requested, today, &[]);
        if status != 0x1a2 {
            let error = result.expect_err(label);
            assert_eq!(error.status_word(), Some(status), "{label}");
            if status == 0x14b {
                assert_eq!(error, FeeLifecycleError::FeeTrialRatesAlreadyMet, "{label}");
            }
            // Debug text, so a NaN rate compares equal to itself.
            assert_eq!(format!("{:?}", tracker.user_states), before, "{label}");
            continue;
        }
        let trial = result.expect(label);
        let written = tracker.user_states[&user].fee_state.expect(label);
        let (end, words) = written.trial.expect(label);
        assert_eq!(
            to_bits(&written.rates),
            to_bits(&floats(&f[19..23])),
            "{label}"
        );
        assert_eq!(written.level.to_bits(), float(f[23]).to_bits(), "{label}");
        assert_eq!(to_bits(&words), to_bits(&floats(&f[24..32])), "{label}");
        assert_eq!(end.get(), f[32].parse::<u32>().unwrap(), "{label}");
        assert_eq!(written.factor.to_bits(), float(f[33]).to_bits(), "{label}");
        assert_eq!(trial.end_day, end.get(), "{label}");
        assert_eq!(
            to_bits(&lanes_of(trial.effective_rates)),
            to_bits(&written.rates),
            "{label}"
        );
    }
}

fn lanes_of(rates: BaseFeeRates) -> [f64; 4] {
    [
        rates.perp_cross,
        rates.perp_add,
        rates.spot_cross,
        rates.spot_add,
    ]
}

/// `research/work-items/RE-010-node115-netting-fees/quotes.tsv`: 1,536 quotes that its `quotes.py`
/// interprets through `0x3c15ba0` (with `0x3c17390` and `0x3c15810` as real code), the vectors
/// action-dispatch `Quotes::quote` is tested against. A row is in the scope of
/// [`quote_standard_perp`] when the record has no trial date (column 6 is 0 or 1; an active record
/// without one rejoins the no-record path at `0x3c16177`), the multiplier is +0.0 (the operand an
/// absent multiplier gets from `xorpd` at `0x3c15cfe`) and the reduced byte `+0x10` is clear. The
/// rate is read through [`FeeStateMap::perp_rate`] and the referral discount through
/// `FeeLifecycleTracker::active_referral_discount`.
const NETTING_QUOTES: &str =
    include_str!("../../../research/work-items/RE-010-node115-netting-fees/quotes.tsv");

#[test]
fn standard_perp_quotes_match_the_interpreted_netting_records() {
    // Zero quotes, debits and rebates among the rows in scope.
    let mut checked = [0; 3];
    for (case, line) in NETTING_QUOTES.lines().enumerate() {
        let row: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(row.len(), 25, "case {case}");
        let n = |i: usize| row[i].parse::<u64>().unwrap();
        let f = |i: usize| row[i].parse::<f64>().unwrap();
        if n(6) == 2 || f(16).to_bits() != 0 || n(17) != 0 {
            continue;
        }
        let user = [n(0) as u8; 20];
        let mut map = FeeStateMap {
            base: [f(7), f(8), 0.0, 0.0],
            states: BTreeMap::new(),
        };
        if n(6) == 1 {
            let state = FeeState {
                rates: [f(7), f(8), 0.0, 0.0],
                level: f(11),
                trial: None,
                factor: f(13),
            };
            map.states.insert(user, state);
        }
        let rate = map.perp_rate(&user, n(4) == 1);
        let schedule = FeeSchedule {
            rates: BaseFeeRates {
                perp_cross: f(7),
                perp_add: f(8),
                spot_cross: 0.0,
                spot_add: 0.0,
            },
            vip_tiers: Vec::new(),
            mm_tiers: Vec::new(),
            referral_discount: f(14),
            referrer_keep: f(15),
            destination: [0; 20],
            extra_destination_fractions: Vec::new(),
            stake_discount_tiers: Vec::new(),
            weigh_spot_volume_double: false,
        };
        let mut tracker = FeeLifecycleTracker::new(schedule, 1);
        let state = tracker.user_states.entry(user).or_default();
        state.referrer = (n(1) != 0).then_some([n(1) as u8; 20]);
        // One ring row; quotes.py adds a second row of 1 to saturate at u64::MAX.
        let rows: &[u64] = if n(3) == u64::MAX {
            &[u64::MAX, 1]
        } else {
            &[n(3)]
        };
        for (token, &cum_raw_vlm) in rows.iter().enumerate() {
            let entry = UserRewardEntry {
                cum_raw_vlm,
                ..UserRewardEntry::default()
            };
            state.token_states.insert(token, entry);
        }
        let discount = tracker.active_referral_discount(&user);
        let quote = quote_standard_perp(rate, discount, n(2)).expect("notional below 2^63");
        assert_eq!(
            (quote.debit, quote.rebate, 0),
            (n(18), n(19), n(20)),
            "case {case}: {line}"
        );
        checked[usize::from(quote.debit != 0) + 2 * usize::from(quote.rebate != 0)] += 1;
    }
    assert_eq!(checked, [28, 25, 18]);
}

/// `research/work-items/RE-004-node115-volume-maker-lane-115/cases.tsv`: its `verify.py`
/// interprets the perp volume writer `0x44896f0` (then the readers `0x3674670` and `0x5b015a0`
/// on the windows it wrote), the perp fee pass `0x44859a0` up to its quote call and the spot fee
/// pass `0x3c0e500` up to its spot quote call, for sides 0 and 1 and markers 0, 1 and 255.
const VOLUME_LANE_CASES: &str =
    include_str!("../../../research/work-items/RE-004-node115-volume-maker-lane-115/cases.tsv");

#[test]
fn volume_lanes_follow_the_interpreted_fill_writers() {
    let mut windows: BTreeMap<&str, BTreeMap<i32, (u64, u64)>> = BTreeMap::new();
    let mut today = 0;
    let mut seen = [0; 3];
    for line in VOLUME_LANE_CASES
        .lines()
        .filter(|line| !line.starts_with('#'))
    {
        let f: Vec<&str> = line.split('\t').collect();
        let n = |i: usize| f[i].parse::<u64>().unwrap();
        let side_marker = || (f[2].parse::<u8>().unwrap(), f[3].parse::<u8>().unwrap());
        match f[0] {
            "today" => today = f[1].parse().unwrap(),
            "row" => {
                let rows = windows.entry(f[1]).or_default();
                rows.insert(f[2].parse().unwrap(), (n(3), n(4)));
            }
            "writer" => {
                let (side, marker) = side_marker();
                assert_eq!(n(4), u64::from(side), "{line}");
                // Only the credited lane of the fill date row moves.
                let lane = credited_lane(side, marker);
                let amount = [n(5), n(6)][lane];
                assert_eq!(n(5) + n(6), amount, "{line}");
                let mut user = windows["user"].clone();
                let row = user.get_mut(&(today - 1)).unwrap();
                *[&mut row.0, &mut row.1][lane] += amount;
                let mut sink = RecordingOverflowSink::default();
                let read = rolling_window(&user, today, WINDOW_DAYS, &mut sink);
                assert_eq!(read, Ok((n(12), n(13))), "{line}");
                // The side 1 call adds the same amount to the aggregate lane 0 read by 0x5b015a0.
                let mut aggregate = windows["aggregate"].clone();
                if side == 1 {
                    assert_eq!(n(10), amount, "{line}");
                    let row = aggregate.get_mut(&(today - 1)).unwrap();
                    *row = (row.0 + n(10), row.1 + n(11));
                } else {
                    assert_eq!((n(10), n(11)), (0, 0), "{line}");
                }
                let read = rolling_window(&aggregate, today, WINDOW_DAYS, &mut sink);
                assert_eq!(read.map(|lanes| lanes.0), Ok(n(14)), "{line}");
                assert!(sink.events.is_empty());
                seen[0] += 1;
            }
            "perp quote" => {
                // The side credited lane 1 is the side quoted at the cross rate.
                let (side, marker) = side_marker();
                assert_eq!(n(4), u64::from(side), "{line}");
                assert_eq!(n(5) == 1, credited_lane(side, marker) == 1, "{line}");
                seen[1] += 1;
            }
            "spot quote" => {
                // The same for markers 0 and 1; marker 255 makes both spot flags nonzero.
                let (side, marker) = side_marker();
                assert_eq!(n(4), u64::from(side), "{line}");
                let cross = n(5) != 0;
                assert_eq!(
                    cross,
                    marker > 1 || credited_lane(side, marker) == 1,
                    "{line}"
                );
                seen[2] += 1;
            }
            other => panic!("unknown row {other}"),
        }
    }
    assert_eq!(seen, [12, 6, 6]);
}

#[test]
fn tier_perps_filter_full_width_words_before_window_reads() {
    // Independent expansion of the bit test at 0x54c2e66 / 0x54c7d58
    // and unsigned subtract-and-compare at 0x54c2feb / 0x54c7d8a.
    let words = (0..=110).chain([128, (1 << 32) + 18, 1 << 63, u64::MAX]);
    let included = tier_perps(2, words.map(|word| (word, word)));
    assert_eq!(
        included.collect::<Vec<_>>(),
        [0, 18, 44, 53, 55, 58, 59, 60, 108, 109]
    );
    for mode in 0..=u8::MAX {
        if mode != 2 {
            let rows = [(61, 1), (u64::MAX, 2), (61, 3)];
            assert_eq!(tier_perps(mode, rows).collect::<Vec<_>>(), [1, 2, 3]);
        }
    }

    // An excluded window would saturate before its total could be filtered.
    let excluded = BTreeMap::from([(99, (u64::MAX, 0)), (98, (1, 0))]);
    let first = BTreeMap::from([(86, (7, 9))]);
    let mut sink = RecordingOverflowSink::default();
    let last = BTreeMap::from([(99, (3, 1))]);
    let perps = tier_perps(2, [(109, &first), (110, &excluded), (108, &last)])
        .map(|rows| rolling_window(rows, 100, WINDOW_DAYS, &mut sink).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(perps, [(7, 9), (3, 1)]);
    assert!(sink.events.is_empty());
}

#[test]
fn tier_perps_change_both_vip_total_and_maker_denominator() {
    let vip = [VipRow {
        ntl_cutoff: 100_000,
        ..vip()[0]
    }];
    let mm = [MmRow {
        maker_fraction_cutoff: 0.5,
        add: -0.000125,
    }];
    let t = tables(&vip, &mm, &[]);
    let old = FeeState::default_for(BASE);
    // (DEX +0x50, (account window, exchange window)). Dropping 61
    // loses one cross unit but also lowers the maker threshold from 6 to 5.
    let rows = [(60, ((4, 2), 8)), (61, ((0, 1), 2)), (108, ((1, 2), 2))];
    for (mode, expected, denominator, rates, rebate) in [
        (2, (5, 4), 10, [BASE[0], mm[0].add, BASE[2], mm[0].add], 1),
        (3, (5, 5), 12, vip[0].rates, 0),
    ] {
        let mut sink = RecordingOverflowSink::default();
        let (perps, totals): (_, Vec<_>) = tier_perps(mode, rows).unzip();
        let windows = AccountWindows {
            spot: (0, 0),
            perps,
        };
        let lanes = account_volume(&windows, false, &mut sink);
        let exchange = exchange_volume(0, false, &totals, &mut sink);
        let state = select_state(&t, lanes, exchange, 0.0, &old, &mut sink).unwrap();
        assert_eq!((lanes, exchange), (expected, denominator));
        assert_eq!(state.rates, rates);
        let quote = quote_standard_perp(state.rates[1], 0.0, 8_000).unwrap();
        assert_eq!(quote.rebate, rebate);
        assert!(sink.events.is_empty());
    }
}
