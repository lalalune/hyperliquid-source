//! Rows interpreted from the node #115 instructions by
//! research/work-items/RE-010-node115-reserve-vote-text/verify.py.

#[path = "support/bole_wire.rs"]
mod bole_wire;
use action_wire::user::nested::global::{DdR, GlobalVote, Rates};
use std::collections::{BTreeMap, BTreeSet};

use exchange::assets::{SpotMeta, SpotPairMeta, SpotTokenMeta, Token};
use exchange::reserve_config::{Change, ReservePatch};
use exchange::reserve_vote::{ReserveVote, ReserveVoteError, SpotView};
use exchange::set_bole::BoleVote;

const NOW: [u32; 3] = [265658659, 40271, 987654321];

fn number(text: &str) -> u64 {
    text.parse().unwrap()
}

/// Quoted strings separated by spaces; `none` is an absent field.
fn strings(text: &str) -> Option<Vec<String>> {
    (text != "none").then(|| {
        let inner = text.strip_prefix('"').unwrap().strip_suffix('"').unwrap();
        inner.split("\" \"").map(String::from).collect()
    })
}

fn string(text: &str) -> Option<String> {
    strings(text).map(|mut all| {
        assert_eq!(all.len(), 1);
        all.remove(0)
    })
}

fn metadata(tokens: &str, pairs: &str) -> (SpotMeta, Vec<Vec<usize>>) {
    let (mut rows, mut spots) = (vec![], vec![]);
    for token in tokens.split(' ') {
        let f: Vec<_> = token.split('/').collect();
        rows.push(SpotTokenMeta {
            sz_decimals: f[0].parse().unwrap(),
            wei_decimals: f[1].parse().unwrap(),
        });
        let listed = f[2].split('+').filter(|pair| *pair != "-");
        spots.push(listed.map(|pair| pair.parse().unwrap()).collect());
    }
    let pair = |text: &str| {
        let (base, quote) = text.split_once('/').unwrap();
        SpotPairMeta {
            base: Token(number(base)),
            quote: Token(number(quote)),
        }
    };
    (
        SpotMeta::new(pairs.split(' ').map(pair).collect(), rows),
        spots,
    )
}

fn change(value: Change) -> String {
    match value {
        Change::Keep => "-".into(),
        Change::Clear => "clear".into(),
        Change::Set(value) => value.to_string(),
    }
}

fn render(patch: &ReservePatch) -> String {
    let cap = |cap: Option<u64>| cap.map_or("-".into(), |cap| cap.to_string());
    let words = |words: &[u64]| {
        words
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join("/")
    };
    [
        patch.rate_curve.map_or("-".into(), |curve| words(&curve)),
        cap(patch.borrow_mint_cap),
        cap(patch.supply_mint_cap),
        cap(patch.borrow_user_mint_cap),
        cap(patch.supply_user_mint_cap),
        change(patch.ltv),
        change(patch.min_oracle_px),
        change(patch.max_oracle_px),
        patch.oracle_px.to_string(),
        patch.now[0].to_string(),
        patch.now[1].to_string(),
        patch.now[2].to_string(),
    ]
    .join(",")
}

fn failure(error: ReserveVoteError, want: &str) -> String {
    match (&error, error.status()) {
        (_, None) => {
            assert!(want.starts_with("panic:"), "{error:?}");
            want.into()
        }
        (ReserveVoteError::UnknownToken(token), Some(tag)) => format!("{tag}:{token}"),
        (ReserveVoteError::NoUsdcPair, Some(tag)) => format!("{tag}:-"),
        (ReserveVoteError::Rejected, Some(tag)) => format!("{tag}:12"),
        (_, Some(tag)) => tag.to_string(),
    }
}

#[test]
fn votes_match_the_target() {
    let (mut accepted, mut refused) = (0, 0);
    for line in include_str!("data/reserve_votes.tsv").lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        let (meta, token_spots) = metadata(f[1], f[2]);
        let price = |entry: &str| entry.split_once('/').map(|(k, v)| (number(k), number(v)));
        let prices: BTreeMap<_, _> = f[3].split(' ').filter_map(price).collect();
        let spot = SpotView {
            meta: &meta,
            token_spots: &token_spots,
            prices: &prices,
        };
        let caps: Vec<_> = f[4]
            .split(' ')
            .map(|cap| (cap != "-").then(|| number(cap)))
            .collect();
        let (ltv, curve, low, high) = (string(f[5]), strings(f[6]), string(f[7]), string(f[8]));
        let wire = GlobalVote::DD_r(DdR {
            t: number(f[0]),
            b: caps[0],
            s: caps[1],
            ub: caps[2],
            us: caps[3],
            l: ltv.as_deref(),
            y: curve.as_ref().map(|c| Rates {
                min_rate: &c[0],
                max_rate: &c[1],
                kink_rate: &c[2],
                kink_utilization: &c[3],
            }),
            upper_mp: low.as_deref(),
            mp: high.as_deref(),
        });
        let BoleVote::Reserve(vote) = bole_wire::project(&wire) else {
            panic!("unexpected route")
        };
        let found = match vote.patch(&spot, NOW) {
            Ok(patch) => {
                accepted += 1;
                render(&patch)
            }
            Err(error) => {
                refused += 1;
                failure(error, f[9])
            }
        };
        assert_eq!(found, f[9], "{line}");
    }
    assert_eq!((accepted, refused), VOTES);
}

#[test]
fn bounds_match_the_target() {
    let mut seen = 0;
    for line in include_str!("data/reserve_vote_bounds.tsv").lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        let (meta, token_spots) = metadata(f[1], f[2]);
        let spot = SpotView {
            meta: &meta,
            token_spots: &token_spots,
            prices: &BTreeMap::new(),
        };
        let (token, text) = (number(f[0]), string(f[3]));
        let show = |result: Option<Result<Change, ReserveVoteError>>, want: &str| match result {
            None => "-".into(),
            Some(Ok(value)) => change(value),
            Some(Err(ReserveVoteError::NoUsdcPair)) => "250".into(),
            Some(Err(error)) => failure(error, want),
        };
        let text = text.as_deref();
        assert_eq!(
            show(text.map(|t| spot.reserve_bound(token, t)), f[4]),
            f[4],
            "{line}"
        );
        assert_eq!(
            show(text.map(|t| spot.price_bound(token, t)), f[5]),
            f[5],
            "{line}"
        );
        seen += 1;
    }
    assert_eq!(seen, BOUNDS);
}

/// A complete vote creates a reserve, and a refused one leaves the map alone.
#[test]
fn a_vote_reaches_the_reserve_map() {
    let (meta, token_spots) = metadata("8/8/- 2/8/0", "1/0");
    let prices = BTreeMap::from([(1, 2_500_000)]);
    let spot = SpotView {
        meta: &meta,
        token_spots: &token_spots,
        prices: &prices,
    };
    let vote = ReserveVote {
        borrow_mint_cap: Some(0),
        supply_mint_cap: Some(9),
        borrow_user_mint_cap: Some(0),
        supply_user_mint_cap: Some(8),
        ltv: Some("0.5"),
        rate_curve: Some(["0.01", "0.6", "0.05", "0.8"]),
        min_oracle_px: Some("0"),
        max_oracle_px: Some("4.5"),
        token: 1,
    };
    let mut reserves = BTreeMap::new();
    vote.apply(&spot, NOW, &BTreeSet::new(), &mut reserves)
        .unwrap();
    let stored = reserves[&1];
    assert_eq!(
        (stored.ltv, stored.min_oracle_px, stored.max_oracle_px),
        (Some(50_000_000_000_000), 0, 4_500_000)
    );
    assert_eq!((stored.oracle_px, stored.last_accrual), (2_500_000, NOW));

    // A quote token may not have an LTV.
    let refused = vote.apply(&spot, NOW, &BTreeSet::from([1]), &mut reserves);
    assert_eq!(refused, Err(ReserveVoteError::Rejected));
    assert_eq!(reserves, BTreeMap::from([(1, stored)]));
}

const VOTES: (usize, usize) = (140, 185);
const BOUNDS: usize = 632;
