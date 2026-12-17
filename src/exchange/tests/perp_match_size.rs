use exchange::{perp_rest_risk, Address};
use node115_assets::{Side, Sz, Szi};
use node115_fees::PRIVILEGED_OPEN_ORDER_ADDRESSES;
use perp_rest_risk::TradeLimits;

use exchange::perp_match_size;
use perp_match_size::{MakerStatus::*, MatchCandidate, MatchSize};

const PAIR: MatchCandidate = MatchCandidate {
    taker: [1; 20],
    taker_side: Side::Bid,
    remaining: Sz(13),
    maker: [2; 20],
    maker_size: Sz(11),
    reduce_position: None,
};
const OPEN: TradeLimits = TradeLimits {
    first: u64::MAX,
    second: 0,
};
const OK: u64 = 0x8000_0000_0000_001b;

#[test]
fn early_stops_precede_both_limits() {
    let mut pair = PAIR;
    pair.maker = pair.taker;
    let stop = |p: MatchCandidate| p.size(|_, _| panic!("unexpected limit query"));
    assert_eq!(stop(pair).maker, SelfTrade);
    pair.remaining = Sz(0);
    assert_eq!(stop(pair).maker, Unchanged);
    pair.maker[19] ^= 1;
    pair.remaining = Sz(5);
    assert_eq!(pair.size(|_, _| OPEN).fill, Sz(5));
    pair = PAIR;
    pair.maker = PRIVILEGED_OPEN_ORDER_ADDRESSES[0];
    assert_eq!(pair.size(|_, _| OPEN).fill, Sz(11));
    pair.taker = PRIVILEGED_OPEN_ORDER_ADDRESSES[1];
    assert_eq!(stop(pair).maker, SelfTrade);
    pair = PAIR;
    pair.maker_size = Sz(0);
    assert_eq!(stop(pair).maker, Unchanged);
    pair.reduce_position = Some(Szi(0));
    assert_eq!(stop(pair).maker, ReduceOnly);
}

#[test]
fn reduction_requires_the_opposite_position_and_two_strict_bounds() {
    for (side, position, maker, remaining, status, fill) in [
        (Side::Bid, -7, 11, 13, ReduceOnly, 0),
        (Side::Ask, 7, 11, 13, ReduceOnly, 0),
        (Side::Ask, -7, 11, 13, ReduceOnly, 7),
        (Side::Bid, 7, 7, 13, Unchanged, 7),
        (Side::Bid, 7, 11, 7, Unchanged, 7),
        (Side::Bid, 7, 11, 8, ReduceOnly, 7),
        (Side::Ask, i64::MIN, u64::MAX, u64::MAX, ReduceOnly, 1 << 63),
    ] {
        let pair = MatchCandidate {
            taker_side: side,
            reduce_position: Some(Szi(position)),
            maker_size: Sz(maker),
            remaining: Sz(remaining),
            ..PAIR
        };
        let result = pair.size(|_, _| {
            assert_ne!(fill, 0);
            OPEN
        });
        assert_eq!(
            result,
            MatchSize {
                maker: status,
                taker_reason: OK,
                remaining: Sz(remaining),
                fill: Sz(fill)
            }
        );
    }
}

#[test]
fn maker_capacity_overrides_reduction_and_zero_skips_taker() {
    let pair = MatchCandidate {
        reduce_position: Some(Szi(8)),
        ..PAIR
    };
    for (first, status) in [(0, Capacity), (7, Capacity), (8, ReduceOnly)] {
        let mut calls = vec![];
        let result = pair.size(|user, side| {
            calls.push((user, side));
            if user == pair.maker {
                TradeLimits { first, second: 0 }
            } else {
                OPEN
            }
        });
        let mut expected = vec![(pair.maker, Side::Ask)];
        if first != 0 {
            expected.push((pair.taker, Side::Bid));
        }
        assert_eq!(calls, expected);
        assert_eq!(
            result,
            MatchSize {
                maker: status,
                taker_reason: OK,
                remaining: Sz(13),
                fill: Sz(first)
            }
        );
    }
}

#[test]
fn taker_reason_uses_the_post_maker_candidate_even_on_partial_fills() {
    for (first, second, reason, remaining, fill) in [
        (7, 0, OK, 13, 7),
        (8, 0, OK, 13, 7),
        (4, 6, 0x8000_0000_0000_0003, 4, 4),
        (4, 7, 0x8000_0000_0000_0004, 4, 4),
        (0, 6, 0x8000_0000_0000_0003, 0, 0),
        (0, 7, 0x8000_0000_0000_0004, 0, 0),
    ] {
        let result = PAIR.size(|user, _| {
            if user == PAIR.maker {
                TradeLimits {
                    first: 7,
                    second: 0,
                }
            } else {
                TradeLimits { first, second }
            }
        });
        assert_eq!(
            result,
            MatchSize {
                maker: Capacity,
                taker_reason: reason,
                remaining: Sz(remaining),
                fill: Sz(fill)
            }
        );
    }
}
