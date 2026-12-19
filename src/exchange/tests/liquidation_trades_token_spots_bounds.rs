use std::collections::BTreeMap;

use exchange::assets::{meta::MetaError, SpotMeta, SpotPairMeta, SpotTokenMeta, Token};
use exchange::liquidation_plan::LiquidationPlan;
use exchange::liquidation_trades::liquidation_trades;
use exchange::reserve_config::{Reserve, ShareState};
use exchange::reserve_vote::SpotView;

#[test]
fn liquidation_trades_returns_err_when_token_spots_shorter_than_tokens() {
    let meta = SpotMeta::new(
        vec![SpotPairMeta {
            base: Token(1),
            quote: Token(0),
        }],
        vec![
            SpotTokenMeta {
                sz_decimals: 2,
                wei_decimals: 8,
            },
            SpotTokenMeta {
                sz_decimals: 2,
                wei_decimals: 8,
            },
        ],
    );
    let token_spots = vec![vec![]];
    let prices = BTreeMap::new();
    let spot = SpotView {
        meta: &meta,
        token_spots: &token_spots,
        prices: &prices,
    };
    let plan = LiquidationPlan {
        debts: vec![(0, 100)],
        supplies: vec![(1, 1_000_000)],
        seized: None,
        split: BTreeMap::new(),
    };
    let mk_reserve = || Reserve {
        ltv: None,
        oracle_px: 1_000_000,
        balances: [0; 3],
        min_oracle_px: 0,
        max_oracle_px: 0,
        borrow_state: ShareState {
            total_shares: 1,
            mint_cap: 1,
            user_mint_cap: 1,
            index: 1,
        },
        supply_state: ShareState {
            total_shares: 1,
            mint_cap: 1,
            user_mint_cap: 1,
            index: 1,
        },
        rate_curve: [0; 4],
        last_accrual: [0; 3],
    };
    let reserves = BTreeMap::from([(0, mk_reserve()), (1, mk_reserve())]);
    let mut next_order = 1;
    let res = liquidation_trades(&plan, &reserves, &spot, &mut next_order);
    assert_eq!(res, Err(MetaError::SpotTokenOutOfBounds { token: 1, len: 1 }));
}
