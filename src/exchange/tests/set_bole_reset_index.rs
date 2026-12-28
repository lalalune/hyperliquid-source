//! Rows interpreted from the node #115 instructions by
//! research/work-items/RE-010-node115-set-bole-reset-index/verify.py and
//! research/work-items/RE-010-node115-set-bole-adl/verify.py.

#[path = "support/bole_wire.rs"]
mod bole_wire;
use action_wire::user::nested::global::{DdAdl, DdRi, GlobalVote};
use std::collections::BTreeMap;

use exchange::action_dispatch::account_preparation::borrow_lend::Settings;
use exchange::action_dispatch::account_windows::Limits;
use exchange::assets::{SpotMeta, SpotTokenMeta};
use exchange::bole_position::{Leg, Position, UserPositions};
use exchange::bole_reserve::BoleMathError;
use exchange::reserve_config::{Reserve, ShareState};
use exchange::reserve_vote::{ReserveVoteError, SpotView};
use exchange::set_bole::*;

const TOKEN: u64 = 5;
type Users = BTreeMap<[u8; 20], UserPositions>;

/// Both sides of the reserve as `total/index/total/index`, then its three balances if
/// given. Two other reserves are beside it.
fn reserves(text: &str) -> BTreeMap<u64, Reserve> {
    let reserve = |f: &[u64]| {
        let side = |total_shares, index| ShareState {
            total_shares,
            mint_cap: 21,
            user_mint_cap: 22,
            index,
        };
        Reserve {
            ltv: Some(23),
            oracle_px: 24,
            balances: f[4..].try_into().unwrap_or([25, 26, 27]),
            min_oracle_px: 28,
            max_oracle_px: 29,
            borrow_state: side(f[0], f[1]),
            supply_state: side(f[2], f[3]),
            rate_curve: [30, 31, 32, 33],
            last_accrual: [34, 35, 36],
        }
    };
    let mut found = BTreeMap::from([(4, reserve(&[1, 2, 3, 4])), (6, reserve(&[5, 6, 7, 8]))]);
    if text != "none" {
        let f: Vec<u64> = text.split('/').map(|f| f.parse().unwrap()).collect();
        found.insert(TOKEN, reserve(&f));
    }
    found
}

/// `address=token:carried/shares/carried/shares,...`, borrow first.
fn users(text: &str, large: bool) -> Users {
    let mut found = Users::new();
    for user in text.split(' ').filter(|user| *user != "-") {
        let (address, tokens) = user.split_once('=').unwrap();
        let digits = format!("{address:0>40}");
        let byte = |at: usize| u8::from_str_radix(&digits[2 * at..][..2], 16).unwrap();
        let key = std::array::from_fn(byte);
        let rows = tokens.split(',').filter(|row| !row.is_empty()).map(|row| {
            let (token, legs) = row.split_once(':').unwrap();
            let f: Vec<u64> = legs.split('/').map(|f| f.parse().unwrap()).collect();
            let leg = |at: usize| Leg {
                carried: f[at],
                shares: f[at + 1],
            };
            let position = Position {
                borrow: leg(0),
                supply: leg(2),
            };
            (token.parse().unwrap(), position)
        });
        let positions = if large {
            UserPositions::Large(rows.collect())
        } else {
            UserPositions::Small(rows.collect())
        };
        found.insert(key, positions);
    }
    found
}

/// Positions by user and token, whatever map holds them.
fn legs(users: &Users) -> Vec<([u8; 20], Vec<Option<Position>>)> {
    let row = |positions: &UserPositions| (0..16).map(|t| positions.get(&t).copied()).collect();
    users.iter().map(|(key, held)| (*key, row(held))).collect()
}

fn settings() -> BoleSettings {
    let limits = Limits {
        periods_ms: [0; 2],
        maxima: [0; 2],
    };
    BoleSettings {
        time_constant: None,
        borrow_lend: Settings {
            limits,
            block_borrow: false,
            require_supply_liquidity: false,
            enabled: false,
            block_borrow_and_withdraw: false,
        },
        account_limits: limits,
        fraction_6e8: 0,
        flag_6f0: false,
        amount_788: 0,
        amount_790: 0,
        amount_798: 0,
        amount_7b0: 0,
        flag_7b8: false,
        flag_7b9: false,
        liquidator_tokens: BTreeMap::new(),
    }
}

/// The packet's spot metadata has eight tokens. The votes here read nothing else of it.
fn with_spot(run: impl FnOnce(&SpotView<'_>)) {
    let token = SpotTokenMeta {
        sz_decimals: 2,
        wei_decimals: 8,
    };
    let meta = SpotMeta::new(Vec::new(), vec![token; 8]);
    run(&SpotView {
        meta: &meta,
        token_spots: &[],
        prices: &BTreeMap::new(),
    });
}

#[test]
fn resets_match_the_target() {
    with_spot(|spot| {
        let mut seen = [0; 4];
        for line in include_str!("data/set_bole_reset_index.tsv")
            .lines()
            .skip(1)
        {
            let f: Vec<_> = line.split('\t').collect();
            let side = if f[0] == "1" {
                Side::Borrow
            } else {
                Side::Supply
            };
            let after = users(if f[5] == "=" { f[2] } else { f[5] }, false);
            for large in [false, true] {
                let (mut pools, mut held) = (reserves(f[1]), users(f[2], large));
                let result = reset_index(&mut pools, &mut held, TOKEN, side);
                let (code, at) = match result {
                    Ok(()) => ("17", 0),
                    Err(ResetIndexError::NoReserve) => ("9", 1),
                    Err(ResetIndexError::Balance(BoleMathError::Overflow)) => ("3", 2),
                    Err(ResetIndexError::Total) => ("7", 3),
                    Err(other) => panic!("{other:?}: {line}"),
                };
                assert_eq!(code, f[3], "{line}");
                assert_eq!(pools, reserves(f[4]), "{line}");
                assert_eq!(legs(&held), legs(&after), "{line}");
                seen[at] += 1;

                let (mut voted_pools, mut voted) = (reserves(f[1]), users(f[2], large));
                let wire = GlobalVote::DD_ri(DdRi {
                    t: TOKEN,
                    s: f[0] == "0",
                });
                let BoleVote::Set(vote) = bole_wire::project(&wire) else {
                    panic!("unexpected route")
                };
                assert_eq!(vote, SetBole::ResetIndex { token: TOKEN, side });
                let reported = vote.apply(&mut settings(), spot, &mut voted_pools, &mut voted);
                let want = match f[3] {
                    "17" => Ok(()),
                    "9" => Err(SetBoleError::NoReserve),
                    _ => Err(SetBoleError::Vote(ReserveVoteError::Rejected)),
                };
                assert_eq!(reported, want, "{line}");
                assert_eq!((voted_pools, legs(&voted)), (pools, legs(&held)), "{line}");
            }
        }
        assert_eq!(seen, [140, 4, 44, 8]);

        for token in [8, u64::MAX] {
            let vote = SetBole::ResetIndex {
                token,
                side: Side::Supply,
            };
            assert_eq!(
                vote.apply(
                    &mut settings(),
                    &spot,
                    &mut reserves("none"),
                    &mut Users::new()
                ),
                Err(SetBoleError::Vote(ReserveVoteError::UnknownToken(token)))
            );
        }
    });
}

#[test]
fn write_offs_match_the_target() {
    with_spot(|spot| {
        let mut seen = BTreeMap::new();
        for line in include_str!("data/set_bole_adl.tsv").lines().skip(1) {
            let f: Vec<_> = line.split('\t').collect();
            let amount = f[0].parse().unwrap();
            let same = |before, after| if after == "=" { before } else { after };
            let (pools_after, users_after) = (same(f[1], f[4]), same(f[2], f[5]));
            for large in [false, true] {
                let (mut pools, mut held) = (reserves(f[1]), users(f[2], large));
                let wire = GlobalVote::DD_adl(DdAdl {
                    t: TOKEN,
                    w: amount,
                });
                let BoleVote::Set(vote) = bole_wire::project(&wire) else {
                    panic!("unexpected route")
                };
                assert_eq!(
                    vote,
                    SetBole::Adl {
                        token: TOKEN,
                        amount
                    }
                );
                let result = match vote.apply(&mut settings(), spot, &mut pools, &mut held) {
                    Ok(()) => "ok".into(),
                    Err(SetBoleError::AmountOutOfRange(value)) => format!("340:{value}"),
                    Err(SetBoleError::NoReserve) => "241:0".into(),
                    Err(SetBoleError::IndexTooLow) => "241:11".into(),
                    Err(SetBoleError::Vote(ReserveVoteError::Rejected)) => "241:12".into(),
                    Err(other) => panic!("{other:?}: {line}"),
                };
                assert_eq!(result, f[3], "{line}");
                assert_eq!(pools, reserves(pools_after), "{line}");
                assert_eq!(legs(&held), legs(&users(users_after, false)), "{line}");
            }
            *seen.entry(f[3].split(':').next().unwrap()).or_insert(0) += 1;
        }
        assert_eq!(seen.values().sum::<i32>(), 57);
        let vote = SetBole::Adl {
            token: 8,
            amount: u64::MAX,
        };
        assert_eq!(
            vote.apply(
                &mut settings(),
                spot,
                &mut reserves("none"),
                &mut Users::new()
            ),
            Err(SetBoleError::Vote(ReserveVoteError::UnknownToken(8)))
        );
    });
}
