//! RE-010 #3912. The ww market check, extra quote set and downstream price update.
use action_wire::user::nested::global::GlobalVote;
use dex_registry::{registry::Pdi, schema::DexMetadata};
use exchange::{
    assets::{NoopOverflowSink, Px, Side, SpotAsset, SpotPairMeta, SpotTokenMeta, Sz, Token},
    global_actions::GlobalActionError::{self, Rejected, Unsupported},
    orchestrator::{Exchange, PerpDexClearinghouse},
    orderbook::{tif_name_codec::Tif, InsertOrderRequest, UnboundedRiskOracle},
};

fn state() -> Exchange {
    let mut ex = Exchange::new();
    ex.spot_meta.tokens = vec![
        SpotTokenMeta {
            sz_decimals: 0,
            wei_decimals: 2
        };
        12
    ];
    ex.spot_meta.universe = [(1, 2), (1, 0), (2, 0), (3, 2), (4, 0)]
        .map(|(base, quote)| SpotPairMeta {
            base: Token(base),
            quote: Token(quote),
        })
        .into();
    for (token, indices) in [(1, vec![0, 1]), (2, vec![2]), (3, vec![3]), (4, vec![4])] {
        ex.spot_orders
            .token_pairs
            .insert(Token(token), indices.into_iter().map(SpotAsset).collect());
    }
    ex.end_state.special_token = Some(3);
    ex.global_settings.xx.insert(7);
    ex.global_settings.ww.extend([4, 5]);
    ex.token_prices.insert(Token(4), 901);
    ex
}

fn apply(ex: &mut Exchange, rows: &[(u64, bool)]) -> Result<(), GlobalActionError> {
    ex.apply_global(0, &GlobalVote::ww(rows.to_vec()), |_| {
        panic!("unexpected name lookup")
    })
}

// One side with no last trade gives the floor midpoint with zero.
fn quote(ex: &mut Exchange, pair: u64, price: u64) {
    ex.spot_orders
        .book_mut(SpotAsset(pair))
        .insert_order(
            InsertOrderRequest {
                oid: pair + 1,
                user: [9; 20],
                side: Side::Ask,
                limit_px: Px(price * 2 + 1),
                sz: Sz(1),
                tif: Tif::Gtc,
                reduce_only: false,
                timestamp: 0,
                cloid: None,
                builder: None,
            },
            &mut UnboundedRiskOracle::default(),
            &mut NoopOverflowSink,
        )
        .unwrap();
}

#[test]
fn ww_checks_all_keys_then_only_enabled_markets_before_writing() {
    let mut ex = state();
    let before = ex.global_settings.clone();
    let prices = ex.token_prices.clone();
    for (rows, status, detail) in [
        ((0..11).map(|i| (i, true)).collect(), 0x158, None),
        (vec![(0, true), (3, false), (12, false)], 0xfa, Some(12)),
        (vec![(3, false)], 0xfa, None),
        (vec![(1, true), (4, false), (5, true)], 0xfa, None),
    ] {
        assert_eq!(apply(&mut ex, &rows), Err(Rejected { status, detail }));
        assert_eq!(ex.global_settings, before);
        assert_eq!(ex.token_prices, prices);
    }
    // Pair 1 exists in the universe but is absent from the token's list.
    ex.spot_orders
        .token_pairs
        .insert(Token(1), vec![SpotAsset(0)]);
    assert_eq!(
        apply(&mut ex, &[(1, true)]),
        Err(Rejected {
            status: 0xfa,
            detail: None
        })
    );
    apply(&mut ex, &[(1, false), (5, false)]).unwrap();
    assert_eq!(ex.global_settings.ww, [3, 4].into());
}

#[test]
fn ww_refreshes_active_and_extra_quotes_then_scales_collateral() {
    let mut ex = state();
    let main = DexMetadata::Main {
        asset_to_recent_oi: vec![],
        override_max_oi_per_second: vec![],
        reset_recent_oi_bucket_guard: Default::default(),
        assets_at_open_interest_cap: Default::default(),
    };
    let row = PerpDexClearinghouse {
        quote_token: Token(1),
        ..Default::default()
    };
    ex.dex_registry.register_main(main, row).unwrap();
    ex.spot_orders.quote_halted = [(Token(0), false), (Token(1), true), (Token(2), false)].into();
    ex.token_prices.insert(Token(1), 999);
    for (pair, price) in [(0, 31), (1, 125), (2, 150), (3, 55)] {
        quote(&mut ex, pair, price);
    }
    for _ in 0..2 {
        apply(&mut ex, &[(1, true), (5, false)]).unwrap();
        assert_eq!(ex.global_settings.xx, [7].into());
        assert_eq!(ex.global_settings.ww, [1, 3, 4].into());
        assert_eq!(
            ex.token_prices,
            [
                (Token(0), 1),
                (Token(1), 125),
                (Token(2), 150),
                (Token(3), 82),
                (Token(4), 901)
            ]
            .into()
        );
        let dex = &ex.dex_registry.get(Pdi(0)).unwrap().clearinghouse;
        assert_eq!(dex.hip3_fee_price, Some(1.25));
    }
}

#[test]
fn empty_ww_still_refreshes_and_a_missing_direct_price_does_not_fall_back() {
    let mut ex = state();
    ex.global_settings.ww.insert(1);
    ex.token_prices.insert(Token(1), 44);
    quote(&mut ex, 0, 31);
    quote(&mut ex, 2, 150);
    quote(&mut ex, 3, 55);
    apply(&mut ex, &[]).unwrap();
    assert_eq!(ex.token_prices[&Token(1)], 44);
    assert_eq!(ex.token_prices[&Token(3)], 82);
    assert!(!ex.token_prices.contains_key(&Token(2)));
    assert_eq!(ex.global_settings.ww, [1, 3, 4, 5].into());
}

#[test]
fn unavailable_outcome_state_or_bad_index_cannot_commit_a_partial_vote() {
    let mut ex = state();
    ex.spot_orders.quote_halted.insert(Token(0), false);
    ex.spot_orders.token_outcomes.insert(Token(1), 42);
    let before = ex.global_settings.clone();
    let prices = ex.token_prices.clone();
    assert_eq!(apply(&mut ex, &[(1, true)]), Err(Unsupported));
    ex.spot_orders.token_outcomes.clear();
    ex.spot_orders
        .token_pairs
        .insert(Token(1), vec![SpotAsset(88)]);
    assert_eq!(apply(&mut ex, &[(1, true)]), Err(Unsupported));
    assert_eq!(ex.global_settings, before);
    assert_eq!(ex.token_prices, prices);
}
