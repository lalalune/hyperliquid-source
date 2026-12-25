//! RE-010 #3924. The apply step 0x2913750 of a decided validator L1 vote against interpreted node #115.
//!
//! Reads `research/work-items/RE-010-node115-l1-vote-apply/cases.tsv`. Its verify.py runs the target's apply step
//! and both copies (0x50d3f40, 0x50d3530) on a laid-out exchange state, with only the market halt 0x2bee760 (and its
//! copies) replaced by a recorder. `Exchange::apply_l1_vote` must give the same reply, halts and state. aqav2.tsv
//! holds the same for the votes E (0x2c51ab0), derived by aqav2.py.
use exchange::{
    action_wire::user::Aqav2Role,
    action_dispatch::{
        aliases::{AliasTable, Overrides},
        checks::TradingState,
        l1_vote::{
            TrackedVote, TrackerTime, VoteContext, VoteKey, VoteStaking, VoteTracker, NICHE_BASE,
        },
        selection::{
            ActionView, Admission, DispatchError, HandlerArgs, HandlerContext, HandlerResult,
        },
    },
    assets::{Pdi as AssetPdi, PerpAsset, PerpAssetMeta, PerpMeta, Token},
    clock::ExchangeTime,
    dex_registry::{
        date_time_display::{Date, Time},
        disabled_record::Timestamp,
        disabled_state_codec::DisabledState,
        registry::Pdi,
        schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State},
    },
    halt::HaltOutcome,
    aqav2::Aqav2Authorization,
    l1_vote_apply::{set_fee_mode, Aqav2Inputs, Aqav2Token, FeeScale, L1VoteError},
    orchestrator::{Exchange, PerpDexClearinghouse},
};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
};

const CASES: &str =
    include_str!("../../../research/work-items/RE-010-node115-l1-vote-apply/cases.tsv");
const AQAV2: &str =
    include_str!("../../../research/work-items/RE-010-node115-l1-vote-apply/aqav2.tsv");
type Address = [u8; 20];

fn user(tag: &str) -> Address {
    if tag == "zero" {
        return [0; 20];
    }
    std::array::from_fn(|i| match i {
        0 => u8::from_str_radix(tag, 16).unwrap(),
        _ => 0x4f + i as u8,
    })
}

fn tag(address: &Address) -> String {
    if *address == [0; 20] {
        return "zero".into();
    }
    format!("{:02x}", address[0])
}

fn list(cell: &str) -> Vec<&str> {
    if cell == "-" {
        return vec![];
    }
    cell.split(',').collect()
}

fn joined(items: Vec<String>) -> String {
    if items.is_empty() {
        return "-".into();
    }
    items.join(",")
}

const DISABLED: [DisabledState; 4] = [
    DisabledState::Na,
    DisabledState::UserDisabled,
    DisabledState::ValidatorDisabled,
    DisabledState::M,
];

fn stamp() -> Timestamp {
    Timestamp {
        date: Date::new(2026, 1).unwrap(),
        time: Time::new(0, 0).unwrap(),
    }
}

fn moment() -> ExchangeTime {
    stamp().into()
}

fn meta(pdi: usize, coins: &str) -> PerpMeta {
    PerpMeta::new(
        AssetPdi(pdi as _),
        coins
            .split('+')
            .filter(|_| !coins.is_empty())
            .map(|name| PerpAssetMeta {
                name: name.into(),
                sz_decimals: 2,
                max_leverage: 25,
            })
            .collect(),
    )
}

/// The exchange state of one row: the cells `dexes`, the disabled digits before the vote, `scales`, `names`, `members`.
fn state(dexes: &str, disabled: &str, scales: &str, names: &str, members: &str) -> Exchange {
    let mut ex = Exchange::new();
    for (i, dex) in dexes.split('|').enumerate() {
        let f: Vec<&str> = dex.split(';').collect();
        let (name, pdi, coins) = (f[0], f[1].parse::<usize>().unwrap(), f[2]);
        let mut row = PerpDexClearinghouse {
            perp_meta: meta(pdi, coins),
            ..Default::default()
        };
        if name == "*" {
            let main = DexMetadata::Main {
                asset_to_recent_oi: vec![],
                override_max_oi_per_second: vec![],
                reset_recent_oi_bucket_guard: Default::default(),
                assets_at_open_interest_cap: Default::default(),
            };
            ex.dex_registry.register_main(main, row).unwrap();
            continue;
        }
        if f[3] == "scaled" {
            row.fee_scales = Some(BTreeMap::new());
        }
        let digit = disabled.as_bytes()[i] - b'0';
        let hip3 = DexMetadata::Hip3 {
            limits: Hip3Limits {
                total_oi_cap2: 1,
                oi_sz_cap_per_perp: 2,
                max_transfer_ntl2: 3,
                max_under_initial_margin_transfer_ntl2: 4,
                daily_px_range: 5.try_into().unwrap(),
                max_n_users_with_positions: 6,
            },
            schema: Box::new(Hip3Schema {
                // The registry refuses a duplicate or long name, so the name is set below.
                name: format!("d{i}"),
                full_name: "Full".into(),
                deployer: [7; 20],
                oracle_updater: None,
                fee_recipient: None,
                asset_to_oi_cap: Default::default(),
                sub_deployers: Default::default(),
            }),
            state: Hip3State {
                last_settlement_time: stamp(),
                deploy_time: stamp(),
                n_reserve_deployments_used: 0,
                disabled_state: DISABLED[digit as usize],
                m: false,
            },
            backstop_liquidator_state: None,
            ss: None,
            df: None,
        };
        let at = ex.dex_registry.register_hip3(hip3, row).unwrap();
        let slot = ex.dex_registry.get_mut(at).unwrap();
        slot.pdi = Pdi(pdi);
        if let DexMetadata::Hip3 { schema, .. } = &mut slot.metadata {
            schema.name = name.into();
        }
    }
    for item in list(scales) {
        let (key, setting) = item.split_once('=').unwrap();
        let (row, asset) = key.split_once('.').unwrap();
        let f: Vec<&str> = setting.split('/').collect();
        let slot = ex
            .dex_registry
            .get_mut(Pdi(row.parse().unwrap()))
            .unwrap();
        slot.clearinghouse.fee_scales.as_mut().unwrap().insert(
            PerpAsset(asset.parse().unwrap()),
            FeeScale {
                value: f[0].parse().unwrap(),
                mode: f[1].parse().unwrap(),
                time: (f[2] == "time").then(moment),
            },
        );
    }
    for item in list(names) {
        let (name, who) = item.split_once('=').unwrap();
        ex.canonical_deployers.insert(name.into(), user(who));
    }
    ex.outcome.affected = list(members).into_iter().map(user).collect();
    ex
}

fn digits(ex: &Exchange) -> String {
    (0..ex.dex_registry.len())
        .map(|i| match &ex.dex_registry.get(Pdi(i)).unwrap().metadata {
            DexMetadata::Main { .. } => '0',
            DexMetadata::Hip3 { state, .. } => {
                let at = DISABLED.iter().position(|d| *d == state.disabled_state);
                char::from(b'0' + at.unwrap() as u8)
            }
        })
        .collect()
}

fn scales(ex: &Exchange) -> String {
    let mut out = vec![];
    for i in 0..ex.dex_registry.len() {
        let slot = ex.dex_registry.get(Pdi(i)).unwrap();
        for (asset, s) in slot.clearinghouse.fee_scales.iter().flatten() {
            let time = if s.time.is_some() { "time" } else { "none" };
            out.push(format!("{i}.{}={:?}/{}/{time}", asset.0, s.value, s.mode));
        }
    }
    joined(out)
}

fn vote(f: &[&str]) -> VoteKey {
    let text = if f[2] == "-" { "" } else { f[2] }.as_bytes().to_vec();
    let flag = f[3] == "1";
    match f[1] {
        "D" => VoteKey::D(text),
        "Q" => VoteKey::Q(user(f[4]), flag),
        "C" => VoteKey::C(text, user(f[4])),
        "P" => VoteKey::P(text, flag),
        "G" => VoteKey::G(text, flag),
        other => panic!("{other}"),
    }
}

/// Reply, halts, disabled digits, scales, names and members after the vote.
fn outcome(ex: &mut Exchange, vote: &VoteKey) -> [String; 6] {
    let mut halts = vec![];
    let result = ex.apply_l1_vote(vote, None, |ex, asset| {
        halts.push(format!("{}@{}", asset.0, digits(ex)));
        Ok(())
    });
    let reply = match result {
        Ok(()) => "ok".into(),
        Err(L1VoteError::Rejected(word)) => format!("{word:#x}"),
        Err(L1VoteError::RejectedWith(word, detail)) => format!("{word:#x}:{detail}"),
        Err(L1VoteError::UnknownCoin(name)) => format!("0x68:{name}"),
        Err(other) => format!("{other:?}"),
    };
    let names = ex.canonical_deployers.iter();
    [
        reply,
        joined(halts),
        digits(ex),
        scales(ex),
        joined(names.map(|(n, a)| format!("{n}={}", tag(a))).collect()),
        joined(ex.outcome.affected.iter().map(tag).collect()),
    ]
}

#[test]
fn apply_agrees_with_the_interpreted_node() {
    let mut lines = CASES.lines();
    assert_eq!(
        lines.next().unwrap(),
        "scenario\tvariant\ttext\tflag\tuser\tdexes\tnames\tmembers\treply\thalts\tdisabled\tscales\tscales_after\t\
         names_after\tmembers_after"
    );
    let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        let (before, after) = f[10].split_once('>').unwrap();
        let mut ex = state(f[5], before, f[11], f[6], f[7]);
        assert_eq!(scales(&ex), f[11], "{} setup", f[0]);
        let got = outcome(&mut ex, &vote(&f));
        assert_eq!(got, [f[8], f[9], after, f[12], f[13], f[14]], "{}", f[0]);
        *kinds.entry(f[1]).or_default() += 1;
    }
    println!("rows per kind: {kinds:?}");
    assert_eq!(kinds.values().sum::<usize>(), 207);
}

/// Wrong readings of the arm must disagree with the table.
#[test]
fn wrong_models_disagree_with_the_table() {
    let mut flag_ignored = 0;
    let mut kept_default = 0;
    let mut kept_time = 0;
    for line in CASES.lines().skip(1) {
        let f: Vec<&str> = line.split('\t').collect();
        let before = f[10].split_once('>').unwrap().0;
        if matches!(f[1], "P" | "G" | "Q") {
            let mut g = f.clone();
            g[3] = if f[3] == "1" { "0" } else { "1" };
            let got = outcome(&mut state(f[5], before, f[11], f[6], f[7]), &vote(&g));
            flag_ignored += usize::from(got[0] != f[8] || got[1] != f[9] || got[3] != f[12]);
        }
        if f[1] == "G" && f[8] == "ok" && f[11] != f[12] {
            kept_default += usize::from(f[12] == "-");
            kept_time += usize::from(f[11].contains("time") && !f[12].contains("time"));
        }
    }
    println!("flag inverted: {flag_ignored}, default dropped: {kept_default}, time cleared: {kept_time}");
    assert!(flag_ignored > 0 && kept_default > 0 && kept_time > 0);
}

#[test]
fn a_nan_scale_becomes_the_bound() {
    // `minsd value, [3.0]` returns the bound when either side is NaN (0x448d187).
    let nan = FeeScale {
        value: f64::NAN,
        mode: 0,
        time: None,
    };
    let mut scales = BTreeMap::from([(PerpAsset(1), nan)]);
    set_fee_mode(&mut scales, PerpAsset(1), 2);
    assert_eq!((scales[&PerpAsset(1)].value, scales[&PerpAsset(1)].mode), (3.0, 2));
}

/// One E row: the reply, the stake checks, the account reads and the token map after the vote.
#[test]
fn aqav2_votes_agree_with_the_interpreted_node() {
    let mut replies = BTreeMap::<String, usize>::new();
    for line in AQAV2.lines().skip(1) {
        let f: Vec<&str> = line.split('\t').collect();
        let mut ex = Exchange::new();
        for item in list(f[5]) {
            let (who, held) = item.split_once('=').unwrap();
            let (token, role) = held.split_once('/').unwrap();
            ex.aqav2_roles.insert(
                user(who),
                Aqav2Authorization {
                    token: Token(token.parse().unwrap()),
                    role: [Aqav2Role::Technical, Aqav2Role::Treasury]
                        [role.parse::<usize>().unwrap()],
                },
            );
        }
        let parties = |cell: &str| -> Vec<Address> { cell.split('/').map(user).collect() };
        for item in list(f[6]) {
            let (token, cell) = item.split_once('=').unwrap();
            let p = parties(cell);
            ex.aqav2_tokens.insert(
                token.parse().unwrap(),
                Aqav2Token {
                    technical_staker: p[0],
                    treasury_staker: p[1],
                    treasury_evm_address: p[2],
                    evm_rebalance_contract: p[3],
                    ie: true,
                },
            );
        }
        let p = parties(f[2]);
        let vote = VoteKey::E {
            token: f[1].parse().unwrap(),
            technical_staker: p[0],
            treasury_staker: p[1],
            treasury_evm_address: p[2],
            evm_rebalance_contract: p[3],
        };
        let words = list(f[7]);
        let (stakes, reads) = (RefCell::new(vec![]), RefCell::new(vec![]));
        let result = ex.apply_l1_vote(
            &vote,
            Some(&Aqav2Inputs {
                token_count: f[3].parse().unwrap(),
                first_contract: (f[4] != "-").then(|| user(f[4])),
                stake: &|_, who| {
                    let word = words[stakes.borrow().len()];
                    stakes.borrow_mut().push(format!("{}/4", tag(&who)));
                    match word.strip_prefix("0x") {
                        Some(hex) => Err(L1VoteError::RejectedWith(
                            u16::from_str_radix(hex, 16).unwrap(),
                            0x1234,
                        )),
                        None => Ok(()),
                    }
                },
                has_code: &|who| {
                    reads.borrow_mut().push(tag(&who));
                    !matches!(f[8], "-" | "empty")
                },
                is_user: &|who| list(f[9]).contains(&tag(&who).as_str()),
            }),
            |_, _| panic!("no halt"),
        );
        let reply = match result {
            Ok(()) => "ok".into(),
            Err(L1VoteError::Rejected(word)) => format!("{word:#x}"),
            Err(L1VoteError::RejectedWith(word, detail)) => format!("{word:#x}:{detail}"),
            Err(other) => format!("{other:?}"),
        };
        let rows = ex.aqav2_tokens.iter().map(|(token, row)| {
            let p = [
                row.technical_staker,
                row.treasury_staker,
                row.treasury_evm_address,
                row.evm_rebalance_contract,
            ];
            let state = if row.ie { "1/kept" } else { "0/new" };
            format!("{token}={}/{state}", p.map(|a| tag(&a)).join("/"))
        });
        let got = [
            reply.clone(),
            joined(stakes.into_inner()),
            joined(reads.into_inner()),
            joined(rows.collect()),
        ];
        assert_eq!(got, [f[10], f[11], f[12], f[13]], "{}", f[0]);
        *replies.entry(reply).or_default() += 1;
    }
    println!("E replies: {replies:?}");
    assert_eq!(replies.values().sum::<usize>(), 60);
}

const DEXES: &str = "*;0;BTC+ETH;fixed|abc;1;abc:X+abc:Y;scaled";

/// Arm 21 of the dispatcher with an open entry of three equal weights: the third validator decides the vote, and
/// the forwarded vote is applied. Returns the three replies.
fn decide(ex: &mut Exchange, key: &VoteKey, header: &[u8], text: &[u8]) -> Vec<Result<bool, L1VoteError>> {
    let voters = ["0a", "0b", "0c"].map(user);
    let context = HandlerContext {
        l1_vote: Some(VoteContext {
            tracker: VoteTracker {
                tracked: BTreeMap::from([(
                    key.clone(),
                    TrackedVote {
                        weights: voters.iter().map(|v| (*v, 1)).collect(),
                        fraction: 2.0 / 3.0,
                        expires: TrackerTime { days: 739_700, secs: 0, nanos: 0 },
                        finished: false,
                        signer_fraction: 0.0,
                        round: None,
                    },
                )]),
                signer_fraction: 0.0,
                enabled: true,
            }
            .into(),
            staking: VoteStaking {
                skip_validator_check: true,
                ..Default::default()
            },
            time: TrackerTime { days: 739_604, secs: 45_296, nanos: 0 },
        }),
        ..Default::default()
    };
    let (overrides, restricted, selector) = (BTreeMap::new(), BTreeSet::new(), Default::default());
    let mut trading = TradingState::default();
    let mut accounts = Default::default();
    let mut replies = vec![];
    for voter in voters {
        let mut gate = Admission {
            overrides: Overrides::Tree(&overrides),
            aliases: AliasTable {
                rows: &[],
                controls: &[],
                buckets: &[],
                seeds: [0, 0],
            },
            restricted: &restricted,
            selector: &selector,
            state: &mut trading,
            accounts: &mut accounts,
        };
        let action = ActionView {
            strings: &[(0x10, text)],
            ..ActionView::inline(header)
        };
        let result = gate.handle(
            action,
            voter,
            &context,
            |va, _| panic!("unexpected resolver {va:#x}"),
            |call| {
                let HandlerArgs::ApplyL1Vote(vote) = call.arguments else {
                    panic!("arm 21 forwards the decided vote");
                };
                assert_eq!(vote, *key);
                ex.apply_l1_vote(&vote, None, |ex, asset| {
                    ex.halt_market(asset, moment(), |_, _| (), |_, _, ()| ())
                        .map(|outcome| assert_eq!(outcome, HaltOutcome::Halted))
                })
            },
        );
        replies.push(match result {
            Ok(HandlerResult::DigestVote { selected }) => Ok(selected),
            Ok(HandlerResult::Forwarded(applied)) => applied.map(|()| true),
            Err(DispatchError::Rejected(word)) => Err(L1VoteError::Rejected(word)),
            other => panic!("{other:?}"),
        });
    }
    replies
}

fn header(kind: u64, text: &[u8], flag: u8) -> [u8; 0xb8] {
    let mut d = [0u8; 0xb8];
    d[..8].copy_from_slice(&(0x86u64 + 21).to_le_bytes());
    d[8..0x10].copy_from_slice(&(NICHE_BASE + kind).to_le_bytes());
    d[0x10..0x18].copy_from_slice(&(text.len() as u64).to_le_bytes());
    d[0x20..0x28].copy_from_slice(&(text.len() as u64).to_le_bytes());
    d[0x28] = flag;
    d
}

fn halted(ex: &Exchange, row: usize) -> Vec<u64> {
    let slot = ex.dex_registry.get(Pdi(row)).unwrap();
    slot.clearinghouse.halted_perps.iter().map(|a| a.0).collect()
}

#[test]
fn arm_21_applies_a_vote_when_it_is_decided() {
    // D halts one market, P disables the DEX and halts all of its markets, G changes one fee mode.
    let mut ex = state(DEXES, "00", "-", "-", "-");
    let text = b"abc:Y";
    let replies = decide(&mut ex, &VoteKey::D(text.to_vec()), &header(0, text, 0), text);
    assert_eq!(replies, [Ok(false), Ok(false), Ok(true)]);
    assert_eq!((halted(&ex, 0), halted(&ex, 1)), (vec![], vec![10_001]));

    let mut ex = state(DEXES, "00", "-", "-", "-");
    let text = b"abc";
    let replies = decide(&mut ex, &VoteKey::P(text.to_vec(), true), &header(3, text, 1), text);
    assert_eq!(replies, [Ok(false), Ok(false), Ok(true)]);
    assert_eq!((halted(&ex, 1), digits(&ex)), (vec![10_000, 10_001], "02".into()));

    let mut ex = state(DEXES, "00", "-", "-", "-");
    let text = b"abc:X";
    let replies = decide(&mut ex, &VoteKey::G(text.to_vec(), false), &header(4, text, 0), text);
    assert_eq!(replies, [Ok(false), Ok(false), Ok(true)]);
    assert_eq!(scales(&ex), "1.10000=1.0/2/none");

    // The error of the apply step is the reply of the deciding vote only.
    let mut ex = state(DEXES, "00", "-", "-", "-");
    let text = b"BTC";
    let replies = decide(&mut ex, &VoteKey::G(text.to_vec(), false), &header(4, text, 0), text);
    assert_eq!(replies, [Ok(false), Ok(false), Err(L1VoteError::Rejected(0x156))]);
}
