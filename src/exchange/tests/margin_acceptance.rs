//! RE-010, Linux node #115 at 0x2c2916b and 0x447df40.
use exchange::{
    assets::{PerpAsset, PerpAssetMeta, Side},
    clearinghouse::leverage_aggregate::{Row, User},
    dex_registry::{registry::Pdi, schema::DexMetadata},
    funding_settlement_user::Position,
    margin_acceptance::{PerpSubmissionError, PositionTerms},
    orchestrator::{Exchange, PerpDexClearinghouse},
    trading::{PerpOrder, PreparedType},
    vaults::deposit::PROTECTED_VAULT_SET_B,
    Address,
};

const ORDINARY: Address = [0x23; 20];
const PROTECTED: Address = PROTECTED_VAULT_SET_B[3];

fn exchange() -> Exchange {
    let mut ex = Exchange::new();
    let mut ch = PerpDexClearinghouse::default();
    ch.perp_meta.universe = ["XYZ", "DEF"]
        .map(|name| PerpAssetMeta {
            name: name.into(),
            sz_decimals: 0,
            max_leverage: 20,
        })
        .into();
    ch.oracle_prices = vec![100, 100];
    ch.margin.table_ids = vec![7, 7];
    ex.dex_registry
        .register_main(
            DexMetadata::Main {
                asset_to_recent_oi: vec![],
                override_max_oi_per_second: vec![],
                reset_recent_oi_bucket_guard: Default::default(),
                assets_at_open_interest_cap: Default::default(),
            },
            ch,
        )
        .unwrap();
    ex
}

fn house(ex: &mut Exchange) -> &mut PerpDexClearinghouse {
    &mut ex.dex_registry.get_mut(Pdi::MAIN).unwrap().clearinghouse
}

fn row(key: u64, reduce_only: bool) -> PerpOrder {
    PerpOrder {
        lots: 2,
        order_type: PreparedType::Limit(2),
        price: 100,
        asset: PerpAsset(key),
        side: Side::Bid,
        reduce_only,
        client_id: None,
    }
}

fn install(
    ex: &mut Exchange,
    user: Address,
    key: u64,
    mode: u8,
    leverage: u32,
    size: i64,
    raw: i64,
) {
    let ch = house(ex);
    ch.funding
        .accounts
        .entry(user)
        .or_default()
        .positions
        .insert(
            key,
            Position {
                margin_mode: mode,
                isolated_balance: raw,
                size,
                funding_accumulators: [2, 3, 4],
            },
        );
    ch.funding.absolute_sizes.insert(key, size.abs());
    ch.margin.terms.insert(
        (user, PerpAsset(key)),
        PositionTerms {
            leverage,
            table_id: 3,
        },
    );
}

#[test]
fn margin_cross_uses_other_positions_and_accepts_zero() {
    let mut ex = exchange();
    install(&mut ex, ORDINARY, 0, 0, 5, 10, 0);
    install(&mut ex, ORDINARY, 1, 0, 10, -5, 0);
    let key = (ORDINARY, PerpAsset(0));
    house(&mut ex)
        .funding
        .accounts
        .get_mut(&ORDINARY)
        .unwrap()
        .cross_balance = -251;
    let err = ex
        .accept_perp_margin_tables(ORDINARY, &[row(0, false)])
        .unwrap_err();
    assert_eq!(err.status(), Some(0x52));
    assert_eq!(
        err,
        PerpSubmissionError::MarginChange {
            market: "XYZ".into()
        }
    );
    assert_eq!(house(&mut ex).margin.terms[&key].table_id, 3);
    assert!(house(&mut ex).funding.touched.is_empty());
    house(&mut ex)
        .funding
        .accounts
        .get_mut(&ORDINARY)
        .unwrap()
        .cross_balance = -250;
    ex.accept_perp_margin_tables(ORDINARY, &[row(0, false)])
        .unwrap();
    let ch = house(&mut ex);
    assert_eq!(
        ch.margin.terms[&key],
        PositionTerms {
            table_id: 7,
            leverage: 5
        }
    );
    assert!(ch.funding.touched.contains(&ORDINARY));
    ch.funding.touched.clear();
    ch.oracle_prices.clear();
    ex.accept_perp_margin_tables(ORDINARY, &[row(0, false)])
        .unwrap();
    assert!(house(&mut ex).funding.touched.is_empty());
}

#[test]
fn margin_isolated_rejection_preserves_the_first_update() {
    let mut ex = exchange();
    install(&mut ex, ORDINARY, 0, 0, 5, 1, 0);
    install(&mut ex, ORDINARY, 1, 1, 5, -1, 119);
    let err = ex
        .accept_perp_margin_tables(ORDINARY, &[row(0, false), row(1, false)])
        .unwrap_err();
    assert_eq!(
        err,
        PerpSubmissionError::MarginChange {
            market: "DEF".into()
        }
    );
    let ch = house(&mut ex);
    assert_eq!(ch.margin.terms[&(ORDINARY, PerpAsset(0))].table_id, 7);
    assert_eq!(ch.margin.terms[&(ORDINARY, PerpAsset(1))].table_id, 3);
    assert!(ch.funding.touched.contains(&ORDINARY));
    install(&mut ex, ORDINARY, 1, 1, 5, -1, 120);
    ex.accept_perp_margin_tables(ORDINARY, &[row(1, false)])
        .unwrap();
}

#[test]
fn margin_reduce_only_and_absent_accounts() {
    let mut ex = exchange();
    ex.accept_perp_margin_tables(ORDINARY, &[row(0, true)])
        .unwrap();
    assert!(house(&mut ex).funding.accounts.is_empty());
    ex.accept_perp_margin_tables(ORDINARY, &[row(0, false)])
        .unwrap();
    let ch = house(&mut ex);
    assert!(ch.funding.accounts[&ORDINARY].positions.is_empty());
    assert!(ch.funding.touched.is_empty());
    ex.accept_perp_margin_tables(PROTECTED, &[row(0, true)])
        .unwrap();
    let ch = house(&mut ex);
    assert_eq!(
        ch.margin.terms[&(PROTECTED, PerpAsset(0))],
        PositionTerms {
            table_id: 50,
            leverage: 20
        }
    );
    assert_eq!(ch.funding.accounts[&PROTECTED].positions[&0].size, 0);
    assert!(ch.funding.touched.contains(&PROTECTED));
}

#[test]
fn margin_protected_leverage_and_balance_are_applied_once() {
    let mut ex = exchange();
    install(&mut ex, PROTECTED, 0, 1, 19, 8, 120);
    install(&mut ex, PROTECTED, 1, 1, 21, -3, 90);
    house(&mut ex).margin.leverage_index.insert(
        PROTECTED,
        User {
            aggregate: 1500,
            assets: [(
                0,
                Row {
                    price: 42,
                    side_values: [4000, 2500],
                    side_quantities: [40, 50],
                    size: 8,
                    leverage: 30,
                },
            )]
            .into(),
        },
    );
    ex.accept_perp_margin_tables(PROTECTED, &[row(0, true), row(1, true), row(0, false)])
        .unwrap();
    let ch = house(&mut ex);
    let user = &ch.funding.accounts[&PROTECTED];
    assert_eq!(user.cross_balance, 120);
    assert_eq!(user.positions[&0].margin_mode, 0);
    assert_eq!(user.positions[&0].funding_accumulators, [2, 3, 4]);
    assert_eq!(user.positions[&1].margin_mode, 1);
    assert_eq!(ch.margin.terms[&(PROTECTED, PerpAsset(1))].table_id, 3);
    assert_eq!(ch.margin.leverage_index[&PROTECTED].aggregate, 1567);
    assert_eq!(ch.margin.leverage_index[&PROTECTED].assets[&0].leverage, 20);
}

#[test]
fn margin_incomplete_or_invalid_state_has_no_native_status() {
    let mut ex = exchange();
    install(&mut ex, ORDINARY, 0, 0, 0, 1, 0);
    for key in [0, 10_000] {
        let err = ex
            .accept_perp_margin_tables(ORDINARY, &[row(key, false)])
            .unwrap_err();
        assert_eq!(err, PerpSubmissionError::InvalidState);
        assert_eq!(err.status(), None);
    }
    assert!(house(&mut ex).funding.touched.is_empty());
}
