//! Target paths and status layouts in RE-010-i3912-global-main-dex-115.
use action_wire::user::nested::global::GlobalVote;
use dex_registry::{registry::Pdi, schema::DexMetadata};
use exchange::{
    global_actions::GlobalActionError::{self, MissingMain, Rejected},
    orchestrator::{Exchange, PerpDexClearinghouse},
};

const LIMIT: u64 = 0x0ccc_cccc_cccc_cccc;

fn apply(ex: &mut Exchange, vote: GlobalVote<'_>) -> Result<(), GlobalActionError> {
    ex.apply_global(0, &vote, |_| panic!("no token lookup"))
}

fn with_main() -> Exchange {
    let mut ex = Exchange::new();
    let main = DexMetadata::Main {
        asset_to_recent_oi: vec![],
        override_max_oi_per_second: vec![],
        reset_recent_oi_bucket_guard: Default::default(),
        assets_at_open_interest_cap: Default::default(),
    };
    ex.dex_registry
        .register_main(main, PerpDexClearinghouse::default())
        .unwrap();
    ex
}

fn fields(ex: &Exchange) -> (bool, u64, u8) {
    let row = &ex.dex_registry.get(Pdi(0)).unwrap().clearinghouse;
    (
        row.risk.adl_enabled,
        row.bridge2_withdraw_fee,
        row.margin.max_cross_leverage,
    )
}

#[test]
fn selector_and_independent_writes() {
    let mut ex = with_main();
    for (word, key, vote) in [
        (29, "k", GlobalVote::k(true)),
        (35, "q", GlobalVote::q(LIMIT - 1)),
        (78, "jj", GlobalVote::jj(50)),
    ] {
        assert_eq!(vote.selector().index(), word - 20);
        assert_eq!(vote.selector().names(), (key, None));
        apply(&mut ex, vote).unwrap();
    }
    assert_eq!(fields(&ex), (true, LIMIT - 1, 50));
    apply(&mut ex, GlobalVote::k(false)).unwrap();
    assert_eq!(fields(&ex), (false, LIMIT - 1, 50));
    apply(&mut ex, GlobalVote::q(0)).unwrap();
    assert_eq!(fields(&ex), (false, 0, 50));
}

#[test]
fn leverage_guard_exhausts_the_input_byte() {
    let mut ex = with_main();
    for cap in 0..=u8::MAX {
        let result = apply(&mut ex, GlobalVote::jj(cap));
        if cap <= 50 {
            assert_eq!(result, Ok(()));
        } else {
            assert_eq!(
                result,
                Err(Rejected {
                    status: 0x42,
                    detail: Some(cap.into())
                })
            );
        }
        assert_eq!(fields(&ex), (false, 0, cap.min(50)));
    }
}

#[test]
fn rejection_precedes_lookup_and_preserves_state() {
    let mut empty = Exchange::new();
    let mut ex = with_main();
    apply(&mut ex, GlobalVote::q(9)).unwrap();
    for state in [&mut empty, &mut ex] {
        for value in [LIMIT, LIMIT + 1, u64::MAX] {
            assert_eq!(
                apply(state, GlobalVote::q(value)),
                Err(Rejected {
                    status: 0x154,
                    detail: Some(value),
                })
            );
        }
        assert_eq!(
            apply(state, GlobalVote::jj(51)),
            Err(Rejected {
                status: 0x42,
                detail: Some(51),
            })
        );
    }
    assert_eq!(fields(&ex), (false, 9, 0));
    for vote in [GlobalVote::k(true), GlobalVote::q(0), GlobalVote::jj(50)] {
        assert_eq!(apply(&mut empty, vote), Err(MissingMain));
    }
    assert_eq!(MissingMain.status(), None);
}

#[test]
fn shortfall_lookup_then_numeric_bound_then_chain_cap() {
    let vote = |ex: &mut Exchange, chain, value| {
        let action = GlobalVote::m(value);
        assert_eq!(action.selector().index(), 11);
        assert_eq!(action.selector().names(), ("m", None));
        ex.apply_global(chain, &action, |_| panic!("no token lookup"))
    };
    assert_eq!(vote(&mut Exchange::new(), 3, u64::MAX), Err(MissingMain));
    let mut ex = with_main();
    let remaining = |ex: &Exchange| {
        ex.dex_registry
            .get(Pdi(0))
            .unwrap()
            .clearinghouse
            .risk
            .adl_shortfall_remaining
    };
    for (chain, cap) in [
        (3, 1_000_000_000_000),
        (2, 5_000_000_000_000),
        (255, 5_000_000_000_000),
    ] {
        for value in [0, cap - 1, cap] {
            vote(&mut ex, chain, value).unwrap();
            assert_eq!(remaining(&ex), value);
        }
        for value in [cap + 1, LIMIT - 1] {
            assert_eq!(
                vote(&mut ex, chain, value),
                Err(Rejected {
                    status: 0x40,
                    detail: None
                })
            );
        }
        for value in [LIMIT, u64::MAX] {
            assert_eq!(
                vote(&mut ex, chain, value),
                Err(Rejected {
                    status: 0x154,
                    detail: Some(value)
                })
            );
        }
        assert_eq!(remaining(&ex), cap);
        apply(&mut ex, GlobalVote::k(true)).unwrap();
        assert_eq!(remaining(&ex), cap);
    }
}
