//! Rows interpreted from the node #115 instructions by
//! research/work-items/RE-010-node115-set-bole-votes/verify.py.

#[path = "support/bole_wire.rs"]
mod bole_wire;
use action_wire::user::nested::global::{BorrowLend, DdBtp, DdRl, DdT, GlobalVote};
use std::collections::BTreeMap;
use std::num::NonZeroU64;

use exchange::action_dispatch::account_preparation::borrow_lend::Settings;
use exchange::action_dispatch::account_windows::Limits;
use exchange::assets::{SpotMeta, SpotPairMeta, SpotTokenMeta, Token};
use exchange::reserve_config::{Change, Reserve, ShareState};
use exchange::reserve_vote::{ReserveVoteError, SpotView};
use exchange::set_bole::*;

/// A value no vote can store, so that every write shows.
const UNSET: u64 = u64::MAX - 1;

fn settings(flag: bool) -> BoleSettings {
    let limits = Limits {
        periods_ms: [UNSET; 2],
        maxima: [UNSET; 2],
    };
    BoleSettings {
        time_constant: Some(UNSET as f64),
        borrow_lend: Settings {
            limits,
            block_borrow: flag,
            require_supply_liquidity: flag,
            enabled: flag,
            block_borrow_and_withdraw: flag,
        },
        account_limits: limits,
        fraction_6e8: UNSET,
        flag_6f0: flag,
        amount_788: UNSET,
        amount_790: UNSET,
        amount_798: UNSET,
        amount_7b0: UNSET,
        flag_7b8: flag,
        flag_7b9: flag,
        liquidator_tokens: BTreeMap::new(),
    }
}

/// Changed settings by offset, as the rows list them.
fn writes(after: &BoleSettings, flag: bool) -> String {
    let (account, shared) = (&after.account_limits, &after.borrow_lend.limits);
    let words = [
        ("6e8", after.fraction_6e8),
        ("728", account.periods_ms[0]),
        ("730", account.maxima[0]),
        ("738", account.periods_ms[1]),
        ("740", account.maxima[1]),
        ("748", shared.periods_ms[1]),
        ("750", shared.maxima[1]),
        ("758", shared.periods_ms[0]),
        ("760", shared.maxima[0]),
        ("788", after.amount_788),
        ("790", after.amount_790),
        ("798", after.amount_798),
        ("7b0", after.amount_7b0),
    ];
    let flags = [
        ("6f0", after.flag_6f0),
        ("7b8", after.flag_7b8),
        ("7b9", after.flag_7b9),
        ("7ba", after.borrow_lend.block_borrow),
        ("7bb", after.borrow_lend.require_supply_liquidity),
        ("7bc", after.borrow_lend.enabled),
        ("7bd", after.borrow_lend.block_borrow_and_withdraw),
    ];
    let words = words
        .iter()
        .filter(|(_, value)| *value != UNSET)
        .map(|(at, value)| format!("{at}={value}"));
    let flags = flags
        .iter()
        .filter(|(_, value)| *value != flag)
        .map(|(at, value)| format!("{at}={}", u8::from(*value)));
    let constant = (after.time_constant != Some(UNSET as f64)).then(|| "670".to_string());
    let found: Vec<_> = constant.into_iter().chain(words).chain(flags).collect();
    if found.is_empty() {
        "-".into()
    } else {
        found.join(" ")
    }
}

fn optional(text: &str) -> Option<u64> {
    (text != "-").then(|| text.parse().unwrap())
}

fn string(text: &str) -> Option<&str> {
    (text != "-").then(|| text.strip_prefix('"').unwrap().strip_suffix('"').unwrap())
}

fn vote<'a>(variant: &str, fields: &'a str) -> SetBole<'a> {
    let f: Vec<_> = fields.split(' ').collect();
    let word = || f[0].parse().unwrap();
    let flag = || f[0] == "1";
    let period = |at: usize| optional(f[at]).map(|value| NonZeroU64::new(value).unwrap());
    let wire = match variant {
        "2" => GlobalVote::DD_e(flag()),
        "5" => GlobalVote::DD_btp(DdBtp {
            t: f[3].parse().unwrap(),
            p: string(f[1]),
            upper_p: string(f[2]),
            c: optional(f[0]),
        }),
        "6" => GlobalVote::DD_P(flag()),
        "7" => GlobalVote::DD_Ps(flag()),
        "8" => GlobalVote::DD_mu(flag()),
        "9" => GlobalVote::DD_f(string(fields).unwrap()),
        "11" => GlobalVote::DD_dp(flag()),
        "12" => GlobalVote::DD_du(flag()),
        "13" => GlobalVote::DD_pmv(word()),
        "14" => GlobalVote::DD_pma(word()),
        "15" => GlobalVote::DD_pmu(word()),
        "16" => GlobalVote::DD_rl(DdRl {
            pmdl: optional(f[0]),
            pmln: optional(f[1]),
            pmbm: period(4),
            ubgln: optional(f[2]),
            ubglm: period(5),
            ubuln: optional(f[3]),
            ubulm: period(6),
        }),
        "17" => GlobalVote::DD_mbs(word()),
        other => panic!("unexpected variant {other}"),
    };
    let BoleVote::Set(vote) = bole_wire::project(&wire) else {
        panic!("unexpected route")
    };
    vote
}

#[test]
fn unrelated_votes_have_no_bole_effect() {
    for vote in [GlobalVote::k(true), GlobalVote::b(9)] {
        assert_eq!(BoleVote::from_global(&vote), None);
    }
}

fn failure(error: &SetBoleError) -> String {
    match error {
        SetBoleError::AmountOutOfRange(value) => format!("340:{value}"),
        SetBoleError::NegativeTimeConstant => "340".into(),
        SetBoleError::Mainnet => "145".into(),
        SetBoleError::Amount(tag) => tag.to_string(),
        SetBoleError::NoReserve => "241:0".into(),
        SetBoleError::IndexTooLow => "241:11".into(),
        SetBoleError::Vote(ReserveVoteError::Rejected) => "241:12".into(),
        SetBoleError::Vote(error) => error.status().unwrap().to_string(),
    }
}

/// The metadata and reserves of the packet.
fn spot_meta() -> (SpotMeta, Vec<Vec<usize>>) {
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
    let pairs = [(1, 0), (2, 0), (5, 3), (2, 3), (5, 0), (7, 0)];
    let spots = [&[][..], &[0], &[3, 1], &[], &[], &[2, 4], &[5], &[5]];
    let row = |(sz_decimals, wei_decimals)| SpotTokenMeta {
        sz_decimals,
        wei_decimals,
    };
    let pair = |(base, quote)| SpotPairMeta {
        base: Token(base),
        quote: Token(quote),
    };
    (
        SpotMeta::new(pairs.map(pair).to_vec(), decimals.map(row).to_vec()),
        spots.map(<[usize]>::to_vec).to_vec(),
    )
}

fn reserves() -> BTreeMap<u64, Reserve> {
    let side = ShareState {
        total_shares: 0,
        mint_cap: 0,
        user_mint_cap: 0,
        index: 1,
    };
    let reserve = Reserve {
        ltv: None,
        oracle_px: 1,
        balances: [0; 3],
        min_oracle_px: 0,
        max_oracle_px: 0,
        borrow_state: side,
        supply_state: side,
        rate_curve: [0; 4],
        last_accrual: [0; 3],
    };
    [1, 2, 5, 6].map(|token| (token, reserve)).into()
}

#[test]
fn votes_match_the_target() {
    let ((meta, token_spots), mut reserves) = (spot_meta(), reserves());
    let prices = BTreeMap::new();
    let spot = SpotView {
        meta: &meta,
        token_spots: &token_spots,
        prices: &prices,
    };
    let (mut stored, mut refused) = (0, 0);
    for line in include_str!("data/set_bole_votes.tsv").lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        // Flags start as the opposite of the value voted for.
        let flag = f[1] == "0";
        let mut after = settings(flag);
        let result = vote(f[0], f[1]).apply(&mut after, &spot, &mut reserves, &mut BTreeMap::new());
        assert_eq!(
            writes(&after, flag),
            if f[0] == "5" { "-" } else { f[3] },
            "{line}"
        );
        match (&result, f[0], f[2]) {
            // The rows give the changes passed to 0x3694bb0, which has its own table.
            (Ok(()) | Err(SetBoleError::Vote(ReserveVoteError::Rejected)), "5", "ok") => {
                let change = |text: &str| match text {
                    "-" => Change::Keep,
                    "clear" => Change::Clear,
                    value => Change::Set(value.parse().unwrap()),
                };
                let args: Vec<_> = f[3].split(':').collect();
                let mut want = BTreeMap::new();
                let token = args[0].parse().unwrap();
                let (low, high, cap) = (change(args[1]), change(args[2]), change(args[3]));
                let direct = set_liquidator_token(&mut want, token, low, high, cap);
                assert_eq!(result, direct.map_err(SetBoleError::Vote), "{line}");
                assert_eq!(after.liquidator_tokens, want, "{line}");
            }
            (Ok(()), _, want) => assert_eq!(want, "ok", "{line}"),
            (Err(error), _, want) => {
                assert_eq!(failure(error), want, "{line}");
                assert!(after.liquidator_tokens.is_empty(), "{line}");
            }
        }
        *(if f[2] == "ok" {
            &mut stored
        } else {
            &mut refused
        }) += 1;
    }
    assert_eq!((stored, refused), (78, 81));
}

#[test]
fn liquidator_tokens_match_the_target() {
    let row = |text: &str| {
        let f: Vec<_> = text.split('/').collect();
        LiquidatorToken {
            cap: optional(f[0]),
            min_px: f[1].parse().unwrap(),
            max_px: f[2].parse().unwrap(),
        }
    };
    let change = |text: &str| match text {
        "-" => Change::Keep,
        "clear" => Change::Clear,
        value => Change::Set(value.parse().unwrap()),
    };
    let mut seen = 0;
    for line in include_str!("data/set_bole_liquidator.tsv").lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        let other = row("11/12/13");
        let mut tokens = BTreeMap::from([(1, other)]);
        if f[0] != "none" {
            tokens.insert(5, row(f[0]));
        }
        let result = set_liquidator_token(&mut tokens, 5, change(f[2]), change(f[3]), change(f[1]));
        assert_eq!(if result.is_ok() { "17" } else { "4" }, f[4], "{line}");
        assert_eq!(
            tokens,
            BTreeMap::from([(1, other), (5, row(f[5]))]),
            "{line}"
        );
        seen += 1;
    }
    assert_eq!(seen, 375);
}

/// Texts in these rows hold no escapes other than the Arabic digit.
fn quoted(text: &str) -> Option<&str> {
    (text != "none").then(|| text.strip_prefix('"').unwrap().strip_suffix('"').unwrap())
}

#[test]
fn time_constants_match_the_target() {
    let ((meta, token_spots), prices) = (spot_meta(), BTreeMap::new());
    let spot = SpotView {
        meta: &meta,
        token_spots: &token_spots,
        prices: &prices,
    };
    let mut seen = 0;
    for line in include_str!("data/set_bole_time_constant.tsv")
        .lines()
        .skip(1)
    {
        let f: Vec<_> = line.split('\t').collect();
        let mut after = settings(false);
        let BoleVote::Set(vote) = bole_wire::project(&GlobalVote::DD_b(quoted(f[0]))) else {
            panic!("unexpected route")
        };
        let result = vote.apply(&mut after, &spot, &mut reserves(), &mut BTreeMap::new());
        let stored = match after.time_constant {
            Some(value) if value == UNSET as f64 => "=".into(),
            Some(value) => format!("{:016x}", value.to_bits()),
            None => "none".into(),
        };
        let result = result.map_or_else(|error| failure(&error), |()| "ok".into());
        assert_eq!([&result, &stored], [f[1], f[2]], "{line}");
        after.time_constant = Some(UNSET as f64);
        assert_eq!(writes(&after, false), "-", "{line}");
        seen += 1;
    }
    assert_eq!(seen, 74);
}

#[test]
fn testnet_actions_match_the_target() {
    use exchange::action_wire::user::BorrowLendOperation::*;
    let ((meta, token_spots), prices) = (spot_meta(), BTreeMap::new());
    let spot = SpotView {
        meta: &meta,
        token_spots: &token_spots,
        prices: &prices,
    };
    let mut seen = 0;
    for line in include_str!("data/set_bole_testnet_action.tsv")
        .lines()
        .skip(1)
    {
        let f: Vec<_> = line.split('\t').collect();
        let operations = [Borrow, Supply, Repay, Withdraw];
        let wire = GlobalVote::DD_t(DdT {
            u: [7; 20],
            a: BorrowLend {
                amount: quoted(f[2]),
                token: f[1].parse().unwrap(),
                operation: operations[f[3].parse::<usize>().unwrap()],
            },
        });
        let BoleVote::Testnet(action) = bole_wire::project(&wire) else {
            panic!("unexpected route")
        };
        let (result, call) = match action.call(f[0].parse().unwrap(), &spot) {
            Err(error) => (failure(&error), "-".into()),
            Ok(call) => {
                assert_eq!(
                    (call.user, call.operation),
                    ([7; 20], operations[f[3].parse::<usize>().unwrap()])
                );
                let amount = call.amount.map_or("-".into(), |amount| amount.to_string());
                ("called".into(), format!("{amount}:{}:{}", call.token, f[3]))
            }
        };
        assert_eq!([&result, &call], [f[4], f[5]], "{line}");
        seen += 1;
    }
    assert_eq!(seen, 305);
}

#[test]
fn backstop_order_sizes_match_the_target() {
    let float = |text: &str| f64::from_bits(u64::from_str_radix(text, 16).unwrap());
    let mut seen = 0;
    for line in include_str!("data/backstop_order_size.tsv").lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        let constant = (f[0] != "none").then(|| float(f[0]));
        let [size, px, min_value] = [f[2], f[3], f[4]].map(|text| text.parse().unwrap());
        let px = NonZeroU64::new(px).unwrap();
        let order = backstop_order_size(constant, float(f[1]), size, px, min_value);
        let order = order.map_or("none".into(), |size| size.to_string());
        assert_eq!(order, f[5], "{line}");
        seen += 1;
    }
    assert_eq!(seen, 384);
}
