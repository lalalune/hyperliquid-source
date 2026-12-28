//! RE-010 #3912. TT conversion, key expansion and the single settings write.
use action_dispatch::reference_oracle::ReferenceKey::*;
use action_wire::user::{
    nested::global::{GlobalVote, ScalarKey::*, Setting, TtMode, UpperTt},
    ContainerMode,
};
use dex_registry::{registry::Pdi, schema::DexMetadata};
use exchange::{
    global_actions::{
        GlobalActionError::{self, MissingMain, Rejected},
        ReferenceOracleSettings,
    },
    orchestrator::{Exchange, PerpDexClearinghouse},
};
use node115_assets::PerpAssetMeta;

const NONE: Setting<'static> = Setting {
    m: None,
    n: None,
    r: None,
    k: None,
    c: None,
};
const LIMIT: u64 = 0x0ccc_cccc_cccc_cccc;

fn main_dex() -> Exchange {
    let mut ex = Exchange::new();
    let mut house = PerpDexClearinghouse::default();
    for name in ["ONE", "TWO", &"π".repeat(50)] {
        house.perp_meta.universe.push(PerpAssetMeta {
            name: name.into(),
            sz_decimals: 1,
            max_leverage: 10,
        });
    }
    ex.dex_registry
        .register_main(
            DexMetadata::Main {
                asset_to_recent_oi: vec![],
                override_max_oi_per_second: vec![],
                reset_recent_oi_bucket_guard: Default::default(),
                assets_at_open_interest_cap: Default::default(),
            },
            house,
        )
        .unwrap();
    ex
}

fn state(ex: &Exchange) -> &ReferenceOracleSettings {
    &ex.dex_registry
        .get(Pdi(0))
        .unwrap()
        .clearinghouse
        .prices
        .reference
}

fn apply(ex: &mut Exchange, vote: UpperTt<'_>) -> Result<(), GlobalActionError> {
    ex.apply_global(0, &GlobalVote::TT(vote), |_| panic!("no token lookup"))
}

fn only(d: Setting<'_>) -> UpperTt<'_> {
    UpperTt {
        d,
        o: vec![],
        s: vec![],
    }
}

#[test]
fn common_fields_merge_and_empty_changes_remove_only_supplied_keys() {
    let mut ex = main_dex();
    let change = Setting {
        m: Some(TtMode::A),
        n: Some(42),
        r: Some("0.875"),
        k: Some(false),
        c: Some(true),
    };
    let vote = GlobalVote::TT(UpperTt {
        d: change,
        o: vec![("TWO", change)],
        s: vec![(UsdtUsdcPx, change), (NativePx, change)],
    });
    for mode in [ContainerMode::Array, ContainerMode::Map] {
        let bytes = vote.encode(mode).unwrap();
        let parsed = GlobalVote::decode(&bytes).unwrap();
        assert_eq!(parsed.selector().index(), 89);
        ex.apply_global(0, &parsed, |_| unreachable!()).unwrap();
    }
    let before = state(&ex);
    assert_eq!(before.overrides.len(), 5);
    assert_eq!(
        (before.common.word, before.common.value),
        (Some(42), Some(0.875))
    );
    assert_eq!(
        (
            before.common.mode,
            before.common.byte_a,
            before.common.byte_b
        ),
        (1, 0, 1)
    );
    for key in [Spot(1), Mark(1), ExternalPerp(1), UsdtUsdc, Native] {
        assert_eq!(before.overrides[&key], before.common);
    }

    let partial = Setting {
        n: Some(0),
        c: Some(false),
        ..NONE
    };
    apply(
        &mut ex,
        UpperTt {
            d: partial,
            o: vec![("TWO", partial)],
            s: vec![(NativePx, NONE)],
        },
    )
    .unwrap();
    let after = state(&ex);
    assert_eq!(
        (after.common.word, after.common.value, after.common.mode),
        (Some(0), Some(0.875), 1)
    );
    assert_eq!((after.common.byte_a, after.common.byte_b), (0, 0));
    assert!(!after.overrides.contains_key(&Native));
    assert_eq!(after.overrides[&UsdtUsdc].word, Some(42));
    for key in [Spot(1), Mark(1), ExternalPerp(1)] {
        let entry = after.overrides[&key];
        assert_eq!((entry.word, entry.value), (Some(0), None));
        assert_eq!((entry.mode, entry.byte_a, entry.byte_b), (3, 2, 0));
    }
    apply(
        &mut ex,
        UpperTt {
            d: NONE,
            o: vec![("TWO", NONE)],
            s: vec![],
        },
    )
    .unwrap();
    assert_eq!(
        state(&ex).overrides.keys().copied().collect::<Vec<_>>(),
        [UsdtUsdc]
    );
}

#[test]
fn interval_before_text_and_ordered_fraction_bounds() {
    let mut ex = main_dex();
    let long = "0".repeat(101);
    let first = Setting {
        n: Some(LIMIT),
        r: Some(&long),
        ..NONE
    };
    assert_eq!(apply(&mut Exchange::new(), only(first)), Err(MissingMain));
    assert_eq!(
        apply(&mut ex, only(first)),
        Err(Rejected {
            status: 0x154,
            detail: Some(LIMIT)
        })
    );
    for (text, status) in [
        (long.as_str(), 0x158),
        ("x", 0xb0),
        ("-0.1", 0x155),
        ("1", 0x155),
        ("2", 0x155),
    ] {
        assert_eq!(
            apply(
                &mut ex,
                only(Setting {
                    r: Some(text),
                    ..NONE
                })
            ),
            Err(Rejected {
                status,
                detail: None
            })
        );
        assert_eq!(state(&ex), &ReferenceOracleSettings::default());
    }
    apply(
        &mut ex,
        only(Setting {
            m: Some(TtMode::E),
            n: Some(LIMIT - 1),
            r: Some(&long[..100]),
            ..NONE
        }),
    )
    .unwrap();
    assert_eq!(state(&ex).common.value, Some(0.));
    assert_eq!(state(&ex).common.mode, 0);
    apply(
        &mut ex,
        only(Setting {
            m: Some(TtMode::D),
            r: Some("0.999"),
            ..NONE
        }),
    )
    .unwrap();
    assert_eq!(state(&ex).common.value, Some(0.999));
    assert_eq!(state(&ex).common.mode, 2);
}

#[test]
fn lookup_precedes_row_conversion_and_late_errors_leave_state_unchanged() {
    let mut ex = main_dex();
    let good = Setting {
        k: Some(true),
        ..NONE
    };
    let bad = Setting {
        r: Some("1"),
        ..NONE
    };
    let name = "π".repeat(50);
    apply(
        &mut ex,
        UpperTt {
            d: good,
            o: vec![(&name, good)],
            s: vec![],
        },
    )
    .unwrap();
    assert!(state(&ex).overrides.contains_key(&Mark(2)));
    let original = state(&ex).clone();
    let long = format!("{name}a");
    for (coin, row, status) in [
        (&long[..], bad, 0x158),
        ("one", bad, 0x68),
        ("ONE", bad, 0x155),
        ("TWO", good, 0xb0),
    ] {
        let vote = UpperTt {
            d: Setting {
                n: Some(77),
                ..NONE
            },
            o: vec![(&name, NONE), (coin, row)],
            s: vec![(
                NativePx,
                Setting {
                    r: Some("bad"),
                    ..NONE
                },
            )],
        };
        assert_eq!(
            apply(&mut ex, vote),
            Err(Rejected {
                status,
                detail: None
            })
        );
        assert_eq!(state(&ex), &original);
    }
}

#[test]
fn map_limits_are_checked_as_each_map_is_reached() {
    let mut ex = main_dex();
    for count in [10_000, 10_001] {
        let too_many = count > 10_000;
        let vote = UpperTt {
            d: NONE,
            o: vec![("unknown", NONE); count],
            s: vec![(NativePx, NONE); 10_001],
        };
        let err = apply(&mut ex, vote).unwrap_err();
        assert_eq!(err.status(), Some(if too_many { 0x158 } else { 0x68 }));
        let vote = UpperTt {
            d: NONE,
            o: vec![],
            s: vec![
                (
                    NativePx,
                    Setting {
                        r: Some("1"),
                        ..NONE
                    }
                );
                count
            ],
        };
        let err = apply(&mut ex, vote).unwrap_err();
        assert_eq!(err.status(), Some(if too_many { 0x158 } else { 0x155 }));
    }
    assert_eq!(state(&ex), &ReferenceOracleSettings::default());
}
