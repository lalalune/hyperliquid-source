//! Rows interpreted from the node #115 instructions by
//! research/work-items/RE-010-node115-backstop-order/verify.py.

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use exchange::assets::{SpotMeta, SpotPairMeta, SpotTokenMeta, Token};
use exchange::backstop_order::*;
use exchange::reserve_config::{Reserve, ShareState};
use exchange::reserve_vote::SpotView;
use exchange::set_bole::LiquidatorToken;

fn reserve(oracle_px: u64) -> Reserve {
    let side = ShareState {
        total_shares: 0,
        mint_cap: 0,
        user_mint_cap: 0,
        index: 1,
    };
    Reserve {
        ltv: None,
        oracle_px,
        balances: [0; 3],
        min_oracle_px: 0,
        max_oracle_px: 0,
        borrow_state: side,
        supply_state: side,
        rate_curve: [0; 4],
        last_accrual: [0; 3],
    }
}

#[test]
fn orders_match_the_target() {
    let row = |(sz_decimals, wei_decimals)| SpotTokenMeta {
        sz_decimals,
        wei_decimals,
    };
    let decimals = [
        (8, 8),
        (0, 5),
        (2, 8),
        (1, 4),
        (3, 9),
        (4, 10),
        (6, 12),
        (8, 8),
    ];
    let pair = |(base, quote)| SpotPairMeta {
        base: Token(base),
        quote: Token(quote),
    };
    let pairs = [(1, 0), (2, 0), (5, 3), (2, 3), (5, 0), (7, 0)].map(pair);
    let meta = SpotMeta::new(pairs.to_vec(), decimals.map(row).to_vec());
    let spots = [&[][..], &[0], &[3, 1], &[], &[], &[2, 4], &[5], &[5]];
    let token_spots = spots.map(<[usize]>::to_vec);
    let prices = BTreeMap::new();
    let spot = SpotView {
        meta: &meta,
        token_spots: &token_spots,
        prices: &prices,
    };
    let float = |text: &str| f64::from_bits(u64::from_str_radix(text, 16).unwrap());
    let word = |text: &str| text.parse::<u64>().unwrap();

    let (mut placed, mut none) = (0, 0);
    for line in include_str!("data/backstop_orders.tsv").lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        let request = BackstopRequest {
            token: word(f[0]),
            sell: f[1] == "1",
            amount: word(f[2]),
            interval_s: float(f[3]),
        };
        let constant = (f[4] != "none").then(|| float(f[4]));
        let mut reserves = BTreeMap::from([1, 2, 4, 5, 6].map(|token| (token, reserve(77))));
        reserves
            .entry(request.token)
            .and_modify(|r| r.oracle_px = word(f[5]));
        let other = LiquidatorToken {
            cap: None,
            min_px: 5,
            max_px: 6,
        };
        let mut bounds = BTreeMap::from([(101, other)]);
        if let Some((low, high)) = f[6].split_once('/') {
            let row = LiquidatorToken {
                cap: None,
                min_px: word(low),
                max_px: word(high),
            };
            bounds.insert(request.token, row);
        }
        let market = |_| PairMarket {
            px: NonZeroU64::new(word(f[7])).unwrap(),
            min_value: word(f[8]),
            fixed_tick: f[9] == "1",
        };
        let order = backstop_order(&request, constant, &bounds, &reserves, &spot, market);
        let shown = match order.unwrap() {
            None => "none".into(),
            Some(o) => format!("{}:{}:{}:{}", o.pair, o.size, o.px, u8::from(o.sell)),
        };
        assert_eq!(shown, f[10], "{line}");
        *(if f[10] == "none" {
            &mut none
        } else {
            &mut placed
        }) += 1;
    }
    assert_eq!((placed, none), (598, 282));
}

#[test]
fn lot_conversion_rejects_invalid_metadata_before_sizing() {
    use exchange::assets::MetaError;

    let order = |token, amount, sz_decimals, wei_decimals| {
        // The listing and the token table are separate inputs to SpotView.
        let meta = SpotMeta::new(
            vec![SpotPairMeta {
                base: Token(1),
                quote: Token(0),
            }],
            vec![
                SpotTokenMeta {
                    sz_decimals: 0,
                    wei_decimals: 8,
                },
                SpotTokenMeta {
                    sz_decimals,
                    wei_decimals,
                },
            ],
        );
        let spot = SpotView {
            meta: &meta,
            token_spots: &[vec![], vec![0], vec![0]],
            prices: &BTreeMap::new(),
        };
        backstop_order(
            &BackstopRequest {
                token,
                sell: true,
                amount,
                interval_s: 1.0,
            },
            None,
            &BTreeMap::new(),
            &BTreeMap::from([(token, reserve(100))]),
            &spot,
            |_| PairMarket {
                px: NonZeroU64::new(100).unwrap(),
                min_value: 0,
                fixed_tick: false,
            },
        )
        .map(|order| order.map(|o| o.size))
    };

    let lot = 10_000_000_000_000_000_000;
    assert_eq!(order(1, lot - 1, 0, 19), Ok(None));
    assert_eq!(order(1, lot, 0, 19), Ok(Some(1)));
    assert_eq!(order(1, 17, 2, 2), Ok(Some(17)));
    assert_eq!(order(1, 0, 0, 20), Ok(None));
    // At both market and limit price 100, each cap is 500 billion lots.
    for difference in 0..20 {
        let lots = u64::MAX / 10_u64.pow(u32::from(difference));
        assert_eq!(
            order(1, u64::MAX, 0, difference),
            Ok(Some(lots.min(500_000_000_000)))
        );
    }
    for difference in 20..=u8::MAX {
        assert_eq!(
            order(1, u64::MAX, 0, difference),
            Err(MetaError::Pow10Overflow(difference))
        );
    }
    assert_eq!(
        order(1, 1, 2, 1),
        Err(MetaError::TokenDecimalUnderflow {
            wei_decimals: 1,
            sz_decimals: 2
        })
    );
    assert_eq!(
        order(2, 1, 0, 0),
        Err(MetaError::SpotTokenOutOfBounds { token: 2, len: 2 })
    );
}
