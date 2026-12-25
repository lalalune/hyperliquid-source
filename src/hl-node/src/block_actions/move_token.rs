//! `move_token`, #115 `0x2a83ef0`: moves an account's collateral between its
//! spot balance and a perpetual DEX, or from one DEX to another through spot
//! (`research/work-items/RE-012-i11358-move-token`).
//!
//! The pass `0x2c37ee0` that the account class setter runs for mode 3 calls it
//! once per perpetual DEX with the source set to that DEX, the destination set to
//! spot and no requested amount (see [`super::account_class::dex_pass`]).
//!
//! The function reads facts that this module takes as inputs: whether the
//! account is a vault (`+0xa18`), each clearinghouse's collateral token
//! (`meta.collateralToken`, `+0x58`), deposit limit (the word `+0x488`, read
//! only when `moh` at `+0x378` is present), `total_net_deposit` (`+0x4a8`) and
//! the withdrawable amount (`0x447c3b0`), and the account's spot total and hold
//! for the token. The two transfer legs (`0x2a82ea0`) are a callback.

use std::fmt;

/// The facts of one clearinghouse (stride 0x510 at exchange `+0x7c8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Clearinghouse {
    /// `meta.collateralToken` (`+0x58`).
    pub collateral: u64,
    /// The word at `+0x488` when `moh` (`+0x378`) is present.
    pub deposit_limit: Option<i64>,
    /// `total_net_deposit` (`+0x4a8`).
    pub total_net_deposit: i64,
    /// What `0x447c3b0(clearinghouse, user, 4, max_withdraw_leverage)` returns.
    pub withdrawable: i64,
}

/// The facts that [`move_token`] reads.
#[derive(Clone, Copy, Debug)]
pub struct Facts<'a> {
    /// The account is a key of the vault map at `+0xa18`.
    pub vault: bool,
    pub dexes: &'a [Clearinghouse],
    /// The account's spot (total, hold) of the token, if it has a row.
    pub spot: Option<(u64, u64)>,
}

/// The two saturating counters that `0x2a83ef0` advances first: exchange
/// `+0xab0` and `+0x38` of the account's entry in the map at `+0x9b0`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    pub moves: u64,
    pub user: u64,
}

/// One call of the leg `0x2a82ea0(out, exchange, dex, user, flag, amount)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Leg {
    pub dex: u64,
    /// 1 moves from the DEX to spot, 0 from spot to the DEX.
    pub flag: u8,
    pub amount: u64,
}

/// What happens on the way, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The withdrawable amount of this source DEX is read.
    Withdrawable(u64),
    /// The saturation report `0x4524e40` with this location.
    Report(&'static str),
    Leg(Leg),
    /// An error that is dropped, not returned: "token mismatch" of the source
    /// while the amount is computed, or the undo leg's error.
    Dropped(String),
}

/// The errors (tag `0x17d`, text payload).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MoveError<E> {
    /// The destination DEX's collateral is not the token.
    TokenMismatch,
    /// The leg from the source DEX to spot failed.
    ToSpot(E),
    /// The leg from spot to the destination DEX failed (after the undo).
    FromSpot(E),
}

impl<E: fmt::Display> fmt::Display for MoveError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MoveError::TokenMismatch => f.write_str("token mismatch"),
            MoveError::ToSpot(e) => write!(f, "move_token to_spot: {e}"),
            MoveError::FromSpot(e) => write!(f, "move_token from_spot: {e}"),
        }
    }
}

/// How `0x2a83ef0` ends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome<E> {
    /// Tag `0x1a2` with the moved amount.
    Moved(u64),
    Failed(MoveError<E>),
    /// An unwrap panics at this location.
    Panic(&'static str),
}

const DEX_INDEX: &str = "clearinghouses.rs:11:29";
const LIMIT_SIGN: &str = "qtys/mod.rs:847:1";
const NTL_SUB: &str = "impl_ntl.rs:70:1";
const WEI_SUB: &str = "impl_wei.rs:6:1";

/// `0x2a83ef0(out, exchange, user, token, from, to, amount)`. `None` for `from`
/// or `to` is the spot balance. `leg` performs a transfer.
pub fn move_token<E: fmt::Display>(
    facts: &Facts<'_>,
    counters: &mut Counters,
    token: u64,
    from: Option<u64>,
    to: Option<u64>,
    amount: Option<u64>,
    events: &mut Vec<Event>,
    mut leg: impl FnMut(Leg) -> Result<(), E>,
) -> Outcome<E> {
    counters.moves = counters.moves.saturating_add(1);
    counters.user = counters.user.saturating_add(1);
    if from == to || facts.vault {
        return Outcome::Moved(0);
    }
    let dex = |i: u64| usize::try_from(i).ok().and_then(|i| facts.dexes.get(i));

    // Headroom of the destination: limit minus total_net_deposit, not below zero.
    let mut cap = None;
    if let Some(t) = to {
        let Some(d) = dex(t) else { return Outcome::Panic(DEX_INDEX) };
        if let Some(limit) = d.deposit_limit {
            if limit < 0 {
                return Outcome::Panic(LIMIT_SIGN);
            }
            let diff = limit.checked_sub(d.total_net_deposit).unwrap_or_else(|| {
                events.push(Event::Report(NTL_SUB));
                limit.saturating_sub(d.total_net_deposit)
            });
            cap = Some(diff.max(0) as u64);
        }
    }

    // What the source can give.
    let available = match from {
        Some(f) => {
            let Some(d) = dex(f) else { return Outcome::Panic(DEX_INDEX) };
            if d.collateral != token {
                events.push(Event::Dropped("token mismatch".into()));
                return Outcome::Moved(0);
            }
            events.push(Event::Withdrawable(f));
            d.withdrawable.max(0) as u64
        }
        None => {
            let (total, hold) = facts.spot.unwrap_or((0, 0));
            match total.checked_sub(hold) {
                Some(free) => free / 100,
                None => {
                    events.push(Event::Report(WEI_SUB));
                    0
                }
            }
        }
    };
    let mut moved = cap.map_or(available, |c| c.min(available));
    if let Some(a) = amount {
        moved = moved.min(a);
    }
    if moved == 0 {
        return Outcome::Moved(0);
    }

    if let Some(f) = from {
        events.push(Event::Leg(Leg { dex: f, flag: 1, amount: moved }));
        if let Err(e) = leg(Leg { dex: f, flag: 1, amount: moved }) {
            return Outcome::Failed(MoveError::ToSpot(e));
        }
    }
    if let Some(t) = to {
        let d = dex(t).expect("checked above");
        if d.collateral != token {
            return Outcome::Failed(MoveError::TokenMismatch);
        }
        events.push(Event::Leg(Leg { dex: t, flag: 0, amount: moved }));
        if let Err(e) = leg(Leg { dex: t, flag: 0, amount: moved }) {
            // 0x2a83e50: give the source back what reached spot; its error is dropped.
            if let Some(f) = from {
                events.push(Event::Leg(Leg { dex: f, flag: 0, amount: moved }));
                if let Err(undo) = leg(Leg { dex: f, flag: 0, amount: moved }) {
                    events.push(Event::Dropped(undo.to_string()));
                }
            }
            return Outcome::Failed(MoveError::FromSpot(e));
        }
    }
    Outcome::Moved(moved)
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTORS: &str = include_str!("../../../../research/work-items/RE-012-i11358-move-token/vectors.tsv");

    fn opt(s: &str) -> Option<u64> {
        (s != "-").then(|| s.parse().unwrap())
    }

    fn event(e: &Event) -> String {
        match e {
            Event::Withdrawable(i) => format!("withdrawable:{i}"),
            Event::Report(l) => format!("report:{l}"),
            Event::Leg(l) => format!("leg:{}:{}:{}", l.dex, l.flag, l.amount),
            Event::Dropped(t) => format!("drop:{t}"),
        }
    }

    #[test]
    fn every_interpreted_move_of_node_115() {
        let mut rows = 0;
        for line in VECTORS.lines().skip(1) {
            let f: Vec<&str> = line.split('\t').collect();
            let token: u64 = f[3].parse().unwrap();
            let dexes: Vec<Clearinghouse> = f[5]
                .split(';')
                .map(|d| {
                    let p: Vec<&str> = d.split(':').collect();
                    Clearinghouse {
                        collateral: p[0].parse().unwrap(),
                        deposit_limit: (p[1] != "-").then(|| p[1].parse().unwrap()),
                        total_net_deposit: p[2].parse().unwrap(),
                        withdrawable: p[3].parse().unwrap(),
                    }
                })
                .collect();
            let spot = match f[6] {
                "-" | "=" => None,
                rows => rows.split(',').find_map(|r| {
                    let p: Vec<u64> = r.split(':').map(|v| v.parse().unwrap()).collect();
                    (p[0] == token).then_some((p[1], p[2]))
                }),
            };
            let facts = Facts { vault: f[4] == "1", dexes: &dexes, spot };
            let outcomes: Vec<bool> = f[7].chars().filter(|&c| c != '-').map(|c| c == '1').collect();
            let c: Vec<u64> = f[8].split(':').map(|v| v.parse().unwrap()).collect();
            let mut counters = Counters { moves: c[0], user: c[1] };
            let mut events = Vec::new();
            let mut n = 0;
            let got = move_token(&facts, &mut counters, token, opt(f[0]), opt(f[1]), opt(f[2]), &mut events, |_| {
                let ok = outcomes.get(n).copied().unwrap_or(true);
                n += 1;
                if ok { Ok(()) } else { Err(format!("leg{}", n - 1)) }
            });
            let result = match &got {
                Outcome::Moved(v) => format!("ok:{v}"),
                Outcome::Failed(e) => format!("err:{e}"),
                Outcome::Panic(_) => "panic".into(),
            };
            assert_eq!(result, f[9], "{line}");
            assert_eq!(format!("{}:{}", counters.moves, counters.user), f[10], "{line}");

            // The target formats a failed leg's error and then drops the moved
            // copy; Rust moves it into the result instead.
            let mut want: Vec<&str> = Vec::new();
            let mut skip_drop = false;
            for t in f[11].split(';').filter(|t| *t != "-") {
                if t.starts_with("format:") {
                    assert!(matches!(got, Outcome::Failed(MoveError::ToSpot(_) | MoveError::FromSpot(_))), "{line}");
                    skip_drop = true;
                } else if skip_drop && t.starts_with("drop:") {
                    skip_drop = false;
                } else if let Some(loc) = t.strip_prefix("panic:") {
                    assert_eq!(got, Outcome::Panic(match loc {
                        DEX_INDEX => DEX_INDEX,
                        LIMIT_SIGN => LIMIT_SIGN,
                        other => panic!("{other}"),
                    }), "{line}");
                } else {
                    want.push(t);
                }
            }
            let have: Vec<String> = events.iter().map(event).collect();
            assert_eq!(have, want, "{line}");
            rows += 1;
        }
        assert_eq!(rows, 251);
    }

    #[test]
    fn dex_pass_moves_whole_withdrawable_to_spot() {
        // The mode 3 pass: from = Some(dex), to = None, amount = None.
        let dexes = [Clearinghouse { collateral: 0, deposit_limit: Some(5), total_net_deposit: 9, withdrawable: 1234 }];
        let facts = Facts { vault: false, dexes: &dexes, spot: None };
        let mut events = Vec::new();
        let mut counters = Counters::default();
        let got = move_token::<String>(&facts, &mut counters, 0, Some(0), None, None, &mut events, |_| Ok(()));
        assert_eq!(got, Outcome::Moved(1234));
        assert_eq!(events, [Event::Withdrawable(0), Event::Leg(Leg { dex: 0, flag: 1, amount: 1234 })]);
    }
}
