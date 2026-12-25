// SPDX-License-Identifier: MIT
//! The checks that the #115 account class setter `0x2c767d0` makes before it
//! changes the class byte at +0x3c of an account's row
//! (`research/work-items/RE-012-i11358-account-class-setter-admission`).
//!
//! The five abstraction actions call it: `userDexAbstraction`,
//! `userPortfolioMargin` and `userSetAbstraction` with flag 1, and
//! `agentEnableDexAbstraction` and `agentSetAbstraction` with flag 0. Only the
//! low bytes of the mode and the flag are read.

/// The vault reply, "Vault may not perform this action."
pub const TAG_VAULT: u16 = 0x15;
/// "Cannot set abstraction for deployer or fee recipient"
pub const TAG_DEPLOYER: u16 = 0x17f;
/// "Abstraction transition not allowed"
pub const TAG_TRANSITION: u16 = 0x181;

/// What `0x2c767d0` does with one request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Rejected(u16),
    /// `0x1a2` without a write: the account already has the class.
    Unchanged,
    /// The paths at `0x2c76d9e` and `0x2c771ac`, which may write the class:
    /// see [`transition`].
    Transition,
}

/// The account's facts that the setter reads, in its order.
#[derive(Clone, Copy, Debug, Default)]
pub struct Facts {
    /// The account is in the vault collection at exchange +0xa18.
    pub vault: bool,
    /// The account is the deployer or fee recipient of a present perpetual
    /// DEX record (+0x7c8), the deployer of a listed token (+0x6c8, +0xb0),
    /// or an active outcome deployer (`0x420e470`). Read only for a mode of 2 or more.
    pub deployer: bool,
    /// Byte +0x3c of the row that `0x2a8a770` returns.
    pub class: u8,
}

pub fn admit(facts: Facts, mode: u8, flag: bool) -> Outcome {
    if facts.vault {
        return Outcome::Rejected(TAG_VAULT);
    }
    if mode >= 2 && facts.deployer {
        return Outcome::Rejected(TAG_DEPLOYER);
    }
    if flag {
        if mode == facts.class {
            return Outcome::Unchanged;
        }
        // `test bpl, 0xfd`
        return if mode & 0xfd == 0 { Outcome::Rejected(TAG_TRANSITION) } else { Outcome::Transition };
    }
    // `bt 0x1a, class`: classes 1, 3 and 4 never change here; others only to 3.
    if (0x1a >> (facts.class & 31)) & 1 == 1 || mode != 3 {
        return Outcome::Rejected(TAG_TRANSITION);
    }
    Outcome::Transition
}

/// "Cannot disable unified account with open positions, open orders, or active TWAP orders"
pub const TAG_UNIFIED_OPEN: u16 = 0x182;
/// "Cannot modify portfolio margin with open positions, open orders, active TWAP orders, borrows, or assets supplied to earn"
pub const TAG_PORTFOLIO_OPEN: u16 = 0x183;
/// "Portfolio margin requires account value of ${} or total volume of ${}."
pub const TAG_PORTFOLIO_THRESHOLD: u16 = 0x187;
/// "Too many portfolio margin users"
pub const TAG_PORTFOLIO_USERS: u16 = 0x18b;

/// What the transition paths `0x2c76d9e` and `0x2c771ac` read
/// (`research/work-items/RE-012-i11358-account-class-transitions`).
#[derive(Clone, Debug, Default)]
pub struct TransitionFacts {
    /// `0x2c774c0`: open positions, open orders or active TWAP orders.
    pub open_exposure: bool,
    /// `any_open` (slot `0x64e7ef8`) of the account's holdings at exchange +0x670.
    pub holdings_open: bool,
    /// The other holdings predicate (slot `0x64e7190`), read when leaving class 4.
    pub holdings_other: bool,
    /// Portfolio margin users, exchange +0xb90, and their limit +0x788.
    pub users: u64,
    pub user_limit: u64,
    /// The caller's volume (`0x294bcd0` over the map at +0x3c58) and the minimum +0x790.
    pub caller_volume: u64,
    pub min_volume: u64,
    /// The account value (slot `0x64e7b60`); a negative value panics.
    pub account_value: i64,
    /// Per perpetual DEX record: the value slot `0x64e6d20` and the factor at +0x4e0.
    pub dex_values: Vec<(i64, f64)>,
    /// The minimum account value, +0x798.
    pub min_account_value: i64,
    /// The class byte of the row that the index at +0x968 yields (0 for a new row).
    pub row_class: u8,
    /// The account is in the set at +0x3ca0.
    pub in_set: bool,
}

/// What a transition does.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Transition {
    Rejected(u16),
    /// `0x187`, with the minimum volume / 100 and the minimum account value / 1e6.
    Threshold { volume: f64, account_value: f64 },
    /// The class written, the new user count and the calls after the write:
    /// `0x2a8cc70` (set member), `0x2a88c90` (into or out of class 4) and
    /// `0x2c37ee0` with its last argument (5 for class 3, 6 otherwise; none for 1).
    Written { class: u8, users: u64, set_call: bool, registry_call: bool, record: Option<u8> },
    /// A negative account value, or a DEX term that converts to `i64::MIN`.
    Panic,
}

const DEX_CAP: i64 = i64::MAX / 100;

fn dex_term(raw: i64, factor: f64) -> Option<i64> {
    let x = raw as f64 * factor;
    // Not finite gives 0; otherwise a saturating conversion. `i64::MIN` panics in `abs`.
    let v = if x.is_finite() { x as i64 } else { 0 };
    if v == i64::MIN {
        return None;
    }
    Some(v.clamp(-DEX_CAP, DEX_CAP))
}

/// The paths after [`admit`] returns [`Outcome::Transition`]. The second value
/// counts the saturation reports (slot `0x64e4ea8`).
pub fn transition(facts: &TransitionFacts, class: u8, mode: u8, flag: bool) -> (Transition, u32) {
    let mut reports = 0;
    let mut add = |a: i64, b: i64| {
        a.checked_add(b).unwrap_or_else(|| {
            reports += 1;
            if b > 0 { i64::MAX } else { i64::MIN }
        })
    };
    let to_portfolio = flag && mode == 4;
    if to_portfolio {
        if facts.account_value < 0 {
            return (Transition::Panic, 0);
        }
        let mut total = 0;
        for &(raw, factor) in &facts.dex_values {
            let Some(term) = dex_term(raw, factor) else { return (Transition::Panic, 0) };
            total = add(total, term);
        }
        let value = add(facts.account_value, total);
        if facts.caller_volume < facts.min_volume && value < facts.min_account_value {
            let t = Transition::Threshold {
                volume: facts.min_volume as f64 / 100.0,
                account_value: facts.min_account_value as f64 / 1e6,
            };
            return (t, reports);
        }
    }
    if flag && class == 3 && facts.open_exposure {
        return (Transition::Rejected(TAG_UNIFIED_OPEN), reports);
    }
    let portfolio = class == 4 || to_portfolio;
    if portfolio {
        let refused = if facts.open_exposure {
            Some(TAG_PORTFOLIO_OPEN)
        } else if to_portfolio && facts.holdings_open {
            Some(TAG_PORTFOLIO_OPEN)
        } else if to_portfolio && facts.users >= facts.user_limit {
            Some(TAG_PORTFOLIO_USERS)
        } else if !to_portfolio && facts.holdings_other {
            Some(TAG_PORTFOLIO_OPEN)
        } else {
            None
        };
        if let Some(tag) = refused {
            return (Transition::Rejected(tag), reports);
        }
    }
    let mut users = facts.users;
    if mode == 4 {
        users = users.saturating_add(1);
    }
    if facts.row_class == 4 {
        users = users.saturating_sub(1);
    }
    let record = (mode != 1).then_some(if mode == 3 { 5 } else { 6 });
    let written =
        Transition::Written { class: mode, users, set_call: facts.in_set, registry_call: portfolio, record };
    (written, reports)
}

/// One call that the pass `0x2c37ee0` makes for a perpetual DEX record
/// (`research/work-items/RE-012-i11358-abstraction-pass-unified`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PassCall {
    /// `0x2a83ef0(exchange, account, collateral, 1, dex, None, 0)`. A reply other
    /// than `0x1a2` is dropped (`0x2aae850`) and the pass goes on.
    Move { collateral: u64, dex: u64 },
    /// `0x2a88380(exchange, account, collateral, 1, dex, impl_abstraction.rs:407:40)`.
    Step { collateral: u64, dex: u64 },
}

/// Why [`dex_pass`] gives no calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PassFault {
    /// A record's index (+0x50) is not below the record count: the unwrap at
    /// `0x2c38a0c` (mode 3) or `0x2c389db` (mode 4) panics. Earlier calls have run.
    Panic { before: usize },
    /// Mode 2 and modes above 4 take paths that are not interpreted.
    NotInterpreted,
}

/// `0x2c37ee0` with the last argument 5, which the class setter passes for mode 3.
/// `dexes` are the perpetual DEX records (+0x7c8, count +0x7d0, stride 0x510) as
/// (index +0x50, collateral +0x58). The selection `0x2c380bd` (through
/// `0x23616f0`/`0x22b4d20`) yields every record's index for modes 3 and 4 and
/// nothing below mode 2. Each index then selects the record whose collateral is used.
pub fn dex_pass(mode: u8, dexes: &[(u64, u64)]) -> Result<Vec<PassCall>, PassFault> {
    if mode < 2 {
        return Ok(Vec::new());
    }
    if mode != 3 && mode != 4 {
        return Err(PassFault::NotInterpreted);
    }
    let mut calls = Vec::with_capacity(dexes.len());
    for &(dex, _) in dexes {
        let Some(&(_, collateral)) = usize::try_from(dex).ok().and_then(|i| dexes.get(i)) else {
            return Err(PassFault::Panic { before: calls.len() });
        };
        calls.push(if mode == 3 { PassCall::Move { collateral, dex } } else { PassCall::Step { collateral, dex } });
    }
    Ok(calls)
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTORS: &str =
        include_str!("../../../../research/work-items/RE-012-i11358-account-class-setter-admission/vectors.tsv");

    #[test]
    fn every_interpreted_outcome_of_node_115() {
        let mut rows = 0;
        for line in VECTORS.lines().skip(1) {
            let f: Vec<&str> = line.split('\t').collect();
            let bit = |i: usize| f[i] == "1";
            let num = |i: usize| f[i].parse::<u8>().unwrap();
            let facts = Facts { vault: bit(0), deployer: bit(1) || bit(2), class: num(3) };
            let want = match f[6] {
                "transition" => Outcome::Transition,
                "0x1a2" => Outcome::Unchanged,
                tag => Outcome::Rejected(u16::from_str_radix(tag.trim_start_matches("0x"), 16).unwrap()),
            };
            assert_eq!(admit(facts, num(4), bit(5)), want, "{line}");
            rows += 1;
        }
        assert_eq!(rows, 130);
    }

    #[test]
    fn every_interpreted_transition_of_node_115() {
        const TRANSITIONS: &str =
            include_str!("../../../../research/work-items/RE-012-i11358-account-class-transitions/vectors.tsv");
        let mut rows = 0;
        for line in TRANSITIONS.lines().skip(1) {
            let f: Vec<&str> = line.split('\t').collect();
            let bit = |i: usize| f[i] == "1";
            let (mode, class, flag) = (f[0].parse().unwrap(), f[1].parse().unwrap(), bit(2));
            // Every row is one that the admission checks hand to a transition.
            assert_eq!(admit(Facts { class, ..Facts::default() }, mode, flag), Outcome::Transition, "{line}");
            let dex_values = match f[11] {
                "-" => vec![],
                list => list
                    .split(';')
                    .map(|pair| {
                        let (raw, factor) = pair.split_once(':').unwrap();
                        (raw.parse().unwrap(), factor.parse().unwrap())
                    })
                    .collect(),
            };
            let facts = TransitionFacts {
                open_exposure: bit(3),
                holdings_open: bit(4),
                holdings_other: bit(5),
                users: f[6].parse().unwrap(),
                user_limit: f[7].parse().unwrap(),
                caller_volume: f[8].parse().unwrap(),
                min_volume: f[9].parse().unwrap(),
                account_value: f[10].parse().unwrap(),
                dex_values,
                min_account_value: f[12].parse().unwrap(),
                row_class: if bit(13) { class } else { 0 },
                in_set: bit(14),
            };
            let (got, reports) = transition(&facts, class, mode, flag);
            let want = if f[15] == "panic" {
                Transition::Panic
            } else {
                let tag = u16::from_str_radix(f[15].trim_start_matches("0x"), 16).unwrap();
                match tag {
                    0x1a2 => {
                        let calls: Vec<&str> = f[19].split(',').collect();
                        let record = calls.iter().find_map(|c| c.strip_prefix("record")).map(|n| n.parse().unwrap());
                        Transition::Written {
                            class: f[17].parse().unwrap(),
                            users: f[18].parse().unwrap(),
                            set_call: calls.contains(&"alias"),
                            registry_call: calls.contains(&"registry"),
                            record,
                        }
                    }
                    0x187 => {
                        let (v, a) = f[16].split_once(',').unwrap();
                        Transition::Threshold { volume: v.parse().unwrap(), account_value: a.parse().unwrap() }
                    }
                    tag => Transition::Rejected(tag),
                }
            };
            assert_eq!(got, want, "{line}");
            if want != Transition::Panic {
                let saturated = if f[20] == "-" { 0 } else { f[20].split(',').count() as u32 };
                assert_eq!(reports, saturated, "{line}");
                if !matches!(want, Transition::Written { .. }) {
                    assert_eq!(f[18].parse::<u64>().unwrap(), facts.users, "{line}");
                }
            }
            rows += 1;
        }
        assert_eq!(rows, 1244);
    }

    #[test]
    fn a_mode_below_two_does_not_read_the_deployers() {
        let facts = Facts { deployer: true, ..Facts::default() };
        assert_eq!(admit(facts, 0, true), Outcome::Unchanged);
        assert_eq!(admit(facts, 1, false), Outcome::Rejected(TAG_TRANSITION));
        assert_eq!(admit(facts, 2, true), Outcome::Rejected(TAG_DEPLOYER));
    }

    #[test]
    fn every_interpreted_dex_pass_of_node_115() {
        const PASSES: &str =
            include_str!("../../../../research/work-items/RE-012-i11358-abstraction-pass-unified/vectors.tsv");
        let mut rows = 0;
        for line in PASSES.lines().skip(1) {
            let f: Vec<&str> = line.split('\t').collect();
            let mode: u8 = f[0].parse().unwrap();
            let dexes: Vec<(u64, u64)> = match f[1] {
                "-" => vec![],
                list => list
                    .split(',')
                    .map(|r| {
                        let (i, t) = r.split_once(':').unwrap();
                        (i.parse().unwrap(), t.parse().unwrap())
                    })
                    .collect(),
            };
            let outcomes: Vec<bool> = f[2].chars().filter(|c| *c != '-').map(|c| c == '1').collect();
            // The interpreted calls, with each dropped move error checked against its outcome.
            let mut want = Vec::new();
            for call in f[4].split(';').filter(|c| *c != "-") {
                let v: Vec<&str> = call.split(':').collect();
                let n = |i: usize| v[i].parse::<u64>().unwrap();
                match v[0] {
                    "move" => {
                        assert_eq!((n(2), n(4), n(5)), (1, 0, 0), "{line}");
                        want.push(PassCall::Move { collateral: n(1), dex: n(3) });
                    }
                    "step" => {
                        assert_eq!(n(2), 1, "{line}");
                        want.push(PassCall::Step { collateral: n(1), dex: n(3) });
                    }
                    "drop" => assert!(!outcomes[want.len() - 1], "{line}"),
                    other => panic!("{other}"),
                }
            }
            let got = dex_pass(mode, &dexes);
            match f[3] {
                "ok" => assert_eq!(got, Ok(want), "{line}"),
                "panic" => assert_eq!(got, Err(PassFault::Panic { before: want.len() }), "{line}"),
                other => panic!("{other}"),
            }
            rows += 1;
        }
        assert_eq!(rows, 101);
        assert_eq!(dex_pass(2, &[(0, 1)]), Err(PassFault::NotInterpreted));
        assert_eq!(dex_pass(5, &[]), Err(PassFault::NotInterpreted));
    }
}
