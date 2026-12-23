//! Regression: priced-base spot volume fallback at 0x3c10000.
//! The interpreted corpus case (base 12, quote 12, sz 40000, px 7000,
//! base entry 250) gives raw volume 1_750_000 = 250 * 7000, i.e. the
//! base entry times the fill price, not times the fill size.
use exchange::{
    action_dispatch::accounts::AccountState,
    assets::{NoopOverflowSink, Side, SpotAsset, SpotPairMeta, SpotTokenMeta, Token},
    clock::ExchangeTime,
    orchestrator::Exchange,
    placement::PlacementFill,
    spot_fill::{SpotFill, SpotFillParticipant},
};

#[test]
fn spot_credit_priced_base_uses_fill_price_not_lots() {
    let mut ex = Exchange::new();
    ex.spot_meta.tokens = [(8, 8), (2, 8), (2, 4)]
        .map(|(sz_decimals, wei_decimals)| SpotTokenMeta {
            sz_decimals,
            wei_decimals,
        })
        .into();
    ex.spot_meta.universe = vec![SpotPairMeta {
        base: Token(1),
        quote: Token(2),
    }];
    ex.token_prices = [(Token(1), 250)].into();
    ex.spot_orders.volumes.priced_bases.insert(Token(1));

    let fill = SpotFill {
        placement: PlacementFill {
            asset: SpotAsset(0),
            lots: 40_000,
            notional: 280_000_000,
            priority: [None; 2],
            second_side: true,
        },
        price: 7_000,
        time: ExchangeTime::from_words([0x7fff_d6de, 0, 5]).unwrap(),
        sides: std::array::from_fn(|i| SpotFillParticipant {
            user: [1 + i as u8; 20],
            oid: 7 + i as u64,
            client_id: None,
            builder: None,
            before: [0, 0],
        }),
        settlement: None,
    };
    let mut accounts = AccountState::default();
    ex.credit_spot_fill(
        &mut accounts,
        &fill,
        Side::Ask,
        &mut NoopOverflowSink,
    )
    .unwrap();

    // 250 * 7000 = 1_750_000 -> 1 millionth; lots would give 10.
    let sums = &ex.open_orders.volumes.spot[&fill.sides[1].user];
    assert_eq!((sums.raw, sums.scaled), (1, 1));
    let day = fill.time.words()[0];
    assert_eq!(ex.spot_orders.volumes.totals[&day].raw, 1);
}
