//! RE-010 #3912. Ordered writes, period selectors and per-DEX account scans.
use action_wire::user::nested::global::{GlobalVote as V, VoteGg, VoteN, VoteQqq};
use exchange::{
    dex_registry::{
        date_time_display::{Date, Time},
        disabled_record::Timestamp,
        disabled_state_codec::DisabledState,
        registry::Pdi,
        schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State},
    },
    global_actions::GlobalActionError::{self, DivisionByZero, Rejected},
    orchestrator::{Exchange, PerpDexClearinghouse},
};
use std::{collections::BTreeSet, num::NonZeroU64};

const LIMIT: u64 = 0x0ccc_cccc_cccc_cccc;
fn apply(ex: &mut Exchange, v: V<'_>) -> Result<(), GlobalActionError> {
    ex.apply_global(0, &v, |_| panic!("no token lookup"))
}
fn numeric(v: u64) -> Result<(), GlobalActionError> {
    Err(Rejected {
        status: 0x154,
        detail: Some(v),
    })
}
fn periods(s: u64, j: u64) -> V<'static> {
    V::N(VoteN {
        s: NonZeroU64::new(s),
        j: NonZeroU64::new(j),
    })
}
fn pair(n: u64, m: u64) -> V<'static> {
    V::qqq(Some(VoteQqq {
        n,
        m: NonZeroU64::new(m).unwrap(),
    }))
}

#[test]
fn selector_words() {
    for (v, index, name) in [
        (periods(1, 2), 38, "N"),
        (V::gg(VoteGg { i: false, s: 1 }), 55, "gg"),
        (V::pp(true), 63, "pp"),
        (V::qqq(None), 110, "qqq"),
    ] {
        assert_eq!(v.selector().index(), index);
        assert_eq!(v.selector().names(), (name, None));
    }
}

#[test]
fn n_skips_absent_fields_and_keeps_first_write_on_second_error() {
    let mut ex = Exchange::new();
    let read = |ex: &Exchange| {
        let s = &ex.global_settings;
        (
            s.upper_n_s.map(NonZeroU64::get),
            s.upper_n_j.map(NonZeroU64::get),
        )
    };
    apply(&mut ex, periods(11, 17)).unwrap();
    assert_eq!(apply(&mut ex, periods(LIMIT, u64::MAX)), numeric(LIMIT));
    assert_eq!(read(&ex), (Some(11), Some(17)));
    assert_eq!(apply(&mut ex, periods(LIMIT - 1, LIMIT)), numeric(LIMIT));
    assert_eq!(read(&ex), (Some(LIMIT - 1), Some(17)));
    apply(&mut ex, periods(0, LIMIT - 1)).unwrap();
    apply(&mut ex, periods(1, 0)).unwrap();
    apply(&mut ex, periods(0, 0)).unwrap();
    assert_eq!(read(&ex), (Some(1), Some(LIMIT - 1)));
}

#[test]
fn gg_selects_one_period_and_leaves_bb_alone() {
    let mut ex = Exchange::new();
    apply(&mut ex, V::bb(77)).unwrap();
    let bb = ex.global_settings.bb;
    for i in [true, false] {
        for (s, millis) in [
            (1, 1_000),
            (7, 7_000),
            (172_799, 172_799_000),
            (172_800, 172_800_000),
            (172_801, 172_800_000),
            (LIMIT - 1, 172_800_000),
        ] {
            let before = ex.global_settings.gg;
            apply(&mut ex, V::gg(VoteGg { i, s })).unwrap();
            let after = ex.global_settings.gg;
            let a = after[usize::from(i)].unwrap();
            assert_eq!(a.interval_ms.get(), millis);
            assert_eq!(a.periods_per_year, 31_536_000_000 / millis);
            assert_eq!(after[usize::from(!i)], before[usize::from(!i)]);
            assert_eq!(ex.global_settings.bb, bb);
        }
        let before = ex.global_settings.gg;
        assert_eq!(
            apply(&mut ex, V::gg(VoteGg { i, s: 0 })),
            Err(DivisionByZero)
        );
        assert_eq!(
            apply(&mut ex, V::gg(VoteGg { i, s: LIMIT })),
            numeric(LIMIT)
        );
        assert_eq!(ex.global_settings.gg, before);
    }
}

#[test]
fn qqq_validates_n_first_and_commits_both_or_neither() {
    let mut ex = Exchange::new();
    apply(&mut ex, pair(0, 1)).unwrap();
    for n in [0, 1, LIMIT - 1, LIMIT, u64::MAX] {
        for m in [1, LIMIT - 1, LIMIT, u64::MAX] {
            let before = ex.global_settings.qqq.clone();
            let got = apply(&mut ex, pair(n, m));
            if n >= LIMIT || m >= LIMIT {
                assert_eq!(got, numeric(if n >= LIMIT { n } else { m }));
                assert_eq!(ex.global_settings.qqq, before);
            } else {
                got.unwrap();
                let saved = ex.global_settings.qqq.as_ref().unwrap();
                assert_eq!((saved.n, saved.m.get()), (n, m));
            }
        }
    }
    apply(&mut ex, V::qqq(None)).unwrap();
    assert_eq!(ex.global_settings.qqq, None);
}

fn named(index: usize) -> DexMetadata {
    let ts = Timestamp {
        date: Date::new(2025, 1).unwrap(),
        time: Time::new(0, 0).unwrap(),
    };
    DexMetadata::Hip3 {
        limits: Hip3Limits {
            total_oi_cap2: 0,
            oi_sz_cap_per_perp: 0,
            max_transfer_ntl2: 0,
            max_under_initial_margin_transfer_ntl2: 0,
            daily_px_range: std::num::NonZeroU64::MIN,
            max_n_users_with_positions: 0,
        },
        schema: Box::new(Hip3Schema {
            name: format!("edge{index}"),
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
    }
}

#[test]
fn pp_preserves_active_sets_across_the_unrolled_loop_and_mode_changes() {
    let mut ex = Exchange::new();
    for count in 0..=25 {
        if count > 0 {
            let i = count - 1;
            let mut row = PerpDexClearinghouse::default();
            let user = [i as u8; 20];
            if i % 2 == 0 {
                row.funding.active_users = Some(BTreeSet::from([user]));
            } else {
                row.risk.active.insert(user);
            }
            if i == 0 {
                ex.dex_registry
                    .register_main(
                        DexMetadata::Main {
                            asset_to_recent_oi: vec![],
                            override_max_oi_per_second: vec![],
                            reset_recent_oi_bucket_guard: Default::default(),
                            assets_at_open_interest_cap: Default::default(),
                        },
                        row,
                    )
                    .unwrap();
            } else {
                ex.dex_registry.register_hip3(named(i), row).unwrap();
            }
        }
        for all in [true, true, false, false] {
            apply(&mut ex, V::pp(all)).unwrap();
            assert_eq!(ex.dex_registry.len(), count);
            for i in 0..count {
                let row = &ex.dex_registry.get(Pdi(i)).unwrap().clearinghouse;
                assert_eq!(row.funding.active_users.is_none(), all);
                assert_eq!(
                    row.funding
                        .active_users
                        .as_ref()
                        .unwrap_or(&row.risk.active),
                    &BTreeSet::from([[i as u8; 20]])
                );
            }
        }
    }
}
