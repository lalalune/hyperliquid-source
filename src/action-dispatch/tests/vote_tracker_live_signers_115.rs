//! RE-010 #3924. The arm-21 tracker chain 0x3691520 -> 0x4224b30 / 0x4224130 / 0x3f0e460 on live staking states,
//! against the interpreted node #115 functions.
//!
//! Reads `research/work-items/RE-010-node115-vote-tracker-live-signers/chain.tsv`. Each vote row was derived by
//! interpreting node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) in
//! `tools/x86_115.py`: the tracker 0x3691520 once per vote with the active-signer builder 0x4224b30, the weights
//! builder 0x4224130 and the vote add 0x3f0e460 interpreted (only the chain's protected-key lookup 0x46f3fc0 is
//! stubbed). Setup and edit rows hold the output of 0x4224b30 called directly on the same live state.
//! `l1_vote::live_active_signers` and `l1_vote::tracker_vote_live` must reproduce every row.
use action_dispatch::{
    action_wire::Address,
    l1_vote::{
        live_active_signers, tracker_vote, tracker_vote_live, TrackedVote, TrackerStaking,
        TrackerTime, VoteRound, NICHE_BASE,
    },
    selection::DispatchError,
};
use node115_staking::delegation::UserDelegation;
use node115_staking::{
    ActiveValidatorStake, DelegationState, JailingTime, RegisteredValidator,
    ValidatorLifecycleState, ValidatorProfileInput,
};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

const CHAIN: &str =
    include_str!("../../../research/work-items/RE-010-node115-vote-tracker-live-signers/chain.tsv");
/// The same chain with the real chain-set selectors (0x46f3fc0, the LazyLock 0x64fdb90 and their initialisers)
/// instead of the protected-key stub; owners `o<40 hex>` are the real protected keys.
const SELECTORS: &str =
    include_str!("../../../research/work-items/RE-010-node115-vote-tracker-chain-selectors/chain.tsv");

/// verify.py's addresses: o<xx> is byte xx then 0x51..=0x63, s<xx> is byte xx then 0x91..=0xa3.
fn address(name: &str) -> Address {
    if name.len() == 41 && name.starts_with('o') {
        return std::array::from_fn(|i| u8::from_str_radix(&name[1 + 2 * i..3 + 2 * i], 16).unwrap());
    }
    let (base, hex) = match name.split_at(1) {
        ("o", hex) => (0x50u8, hex),
        ("s", hex) => (0x90u8, hex),
        _ => panic!("address {name}"),
    };
    let first = u8::from_str_radix(hex, 16).unwrap();
    std::array::from_fn(|i| if i == 0 { first } else { base + i as u8 })
}

fn name(a: &Address) -> String {
    let owner: Address = std::array::from_fn(|i| if i == 0 { a[0] } else { 0x50 + i as u8 });
    let signer: Address = std::array::from_fn(|i| if i == 0 { a[0] } else { 0x90 + i as u8 });
    if *a == owner {
        format!("o{:02x}", a[0])
    } else if *a == signer {
        format!("s{:02x}", a[0])
    } else {
        format!("o{}", a.iter().map(|b| format!("{b:02x}")).collect::<String>())
    }
}

fn list(text: &str) -> Vec<&str> {
    if text == "none" || text == "-" {
        vec![]
    } else {
        text.split(',').collect()
    }
}

fn map_text(w: &BTreeMap<Address, u64>) -> String {
    let form = if w.len() <= 64 { "ring" } else { "tree" };
    let items: Vec<String> = w.iter().map(|(k, v)| format!("{}={v}", name(k))).collect();
    format!(
        "{form}:{}",
        if items.is_empty() {
            "none".to_string()
        } else {
            items.join(",")
        }
    )
}

fn members_text(s: &BTreeSet<Address>) -> String {
    if s.is_empty() {
        "-".to_string()
    } else {
        s.iter().map(name).collect::<Vec<_>>().join(",")
    }
}

fn round_text(r: &Option<VoteRound>) -> String {
    match r {
        None => "none".to_string(),
        Some(r) => format!(
            "pending={};validators={};signers={}",
            r.pending as u8,
            members_text(&r.validators),
            members_text(&r.signers)
        ),
    }
}

fn entry_matches(e: &TrackedVote, text: &str) -> bool {
    let kv: BTreeMap<&str, &str> = text
        .split(';')
        .map(|p| p.split_once('=').unwrap())
        .collect();
    map_text(&e.weights) == kv["weights"]
        && e.fraction.to_bits() == kv["fraction"].parse::<f64>().unwrap().to_bits()
        && e.signer_fraction.to_bits() == kv["second"].parse::<f64>().unwrap().to_bits()
        && (e.finished as u8).to_string() == kv["finished"]
}

struct Live {
    state: ValidatorLifecycleState,
    delegations: DelegationState,
    cap: Option<usize>,
    signer_set: BTreeSet<Address>,
    second: f64,
    mode: u8,
    /// Selector A's set of the chain, when the table names it (only for the SelectorA control).
    a_set: Option<BTreeSet<Address>>,
}

fn self_delegation(amount: u64) -> UserDelegation {
    UserDelegation {
        amount,
        locked_until: JailingTime::default(),
    }
}

fn stake(v: &str) -> ActiveValidatorStake {
    let (min, cur) = v.split_once('/').unwrap();
    ActiveValidatorStake {
        epoch_min_stake: min.parse().unwrap(),
        current_stake: cur.parse().unwrap(),
    }
}

fn cap(v: &str) -> Option<usize> {
    (v != "-").then(|| v.parse().unwrap())
}

fn live(setup: &str) -> Live {
    let kv: BTreeMap<&str, &str> = setup
        .split(';')
        .map(|p| p.split_once('=').unwrap())
        .collect();
    let mut state = ValidatorLifecycleState::default();
    for kv in list(kv["profiles"]) {
        let (owner, signer) = kv.split_once('>').unwrap();
        let owner = address(owner);
        let profile = ValidatorProfileInput {
            signer: address(signer),
            node_ip: [8, 8, 8, owner[0]],
            name: "v".into(),
            description: "validator".into(),
            commission_bps: 0,
            disable_delegations: false,
        };
        state.validators.insert(
            owner,
            RegisteredValidator {
                profile,
                registered_at: JailingTime::default(),
                last_signer_or_ip_change: JailingTime::default(),
                total_delegated: 0,
            },
        );
    }
    state
        .protected_validators
        .extend(list(kv["protected"]).into_iter().map(address));
    let mut delegations = DelegationState {
        min_self_delegation_for_delegations: kv["min"].parse().unwrap(),
        ..DelegationState::default()
    };
    let (_form, stakes) = kv["stakes"].split_once(':').unwrap();
    for item in list(stakes) {
        let (owner, v) = item.split_once('=').unwrap();
        delegations.active_stakes.insert(address(owner), stake(v));
    }
    for item in list(kv["self"]) {
        let (owner, v) = item.split_once('=').unwrap();
        let owner = address(owner);
        delegations.user_delegations.insert(
            owner,
            BTreeMap::from([(owner, self_delegation(v.parse().unwrap()))]),
        );
    }
    Live {
        state,
        delegations,
        cap: cap(kv["cap"]),
        signer_set: list(kv["set"]).into_iter().map(address).collect(),
        second: kv["second"].parse().unwrap(),
        mode: kv["mode"].parse().unwrap(),
        a_set: kv
            .get("a_set")
            .map(|v| list(v).into_iter().map(address).collect()),
    }
}

/// Model variants: the faithful one and the model controls.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Variant {
    Model,
    CapIgnored,
    MinimumIgnored,
    ProtectedIgnored,
    OwnersNotSigners,
    NonZeroWeightsOnly,
    RankByCurrent,
    /// The builder reads selector A's set instead of B's (the LazyLock 0x64fdb90 on chain 3).
    SelectorA,
}

fn active_for(v: Variant, l: &Live) -> BTreeSet<Address> {
    let mut state = l.state.clone();
    let mut deleg = l.delegations.clone();
    let mut cap = l.cap;
    match v {
        Variant::Model => return live_active_signers(&l.state, &l.delegations, l.cap),
        Variant::CapIgnored => cap = None,
        Variant::MinimumIgnored => deleg.min_self_delegation_for_delegations = 0,
        Variant::ProtectedIgnored => state.protected_validators.clear(),
        Variant::OwnersNotSigners => {
            let selected = state.select_epoch_owners(&deleg.active_stakes, cap, &deleg);
            return selected.0.into_keys().collect();
        }
        Variant::NonZeroWeightsOnly => {
            let selected = state.select_epoch_owners(&deleg.active_stakes, cap, &deleg);
            return state
                .signer_weights(&selected)
                .into_iter()
                .filter(|(_, w)| *w != 0)
                .map(|(k, _)| k)
                .collect();
        }
        Variant::SelectorA => {
            if let Some(a) = &l.a_set {
                state.protected_validators = a.clone();
            }
        }
        Variant::RankByCurrent => {
            for s in deleg.active_stakes.values_mut() {
                s.epoch_min_stake = s.current_stake;
            }
        }
    }
    live_active_signers(&state, &deleg, cap)
}

/// Rows of chain.tsv the variant gets wrong, as "scenario/step".
fn disagreements(v: Variant) -> (Vec<String>, usize) {
    disagreements_in(CHAIN, v)
}

fn disagreements_in(table: &str, v: Variant) -> (Vec<String>, usize) {
    let time = TrackerTime {
        days: 739_604,
        secs: 45_296,
        nanos: 789_000_000,
    };
    let mut lines = table.lines();
    assert_eq!(
        lines.next().unwrap(),
        "scenario\tstep\taction\tresult\tentries\tentry\tround\tactive_calls"
    );
    let mut bad = vec![];
    let mut rows = 0;
    let mut sc: Option<(String, Live, BTreeMap<Vec<u8>, TrackedVote>)> = None;
    for line in lines {
        rows += 1;
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 8, "{line}");
        if f[2] == "setup" {
            sc = Some((f[0].to_string(), live(f[3]), BTreeMap::new()));
        }
        let (scenario, l, tracked) = sc.as_mut().unwrap();
        assert_eq!(scenario, f[0]);
        let tag = format!("{}/{}", f[0], f[1]);
        if f[2] != "setup" && f[3] == "edit" {
            let (kind, arg) = f[2].split_once(':').unwrap();
            match kind {
                "cap" => l.cap = cap(arg),
                "stake" => {
                    let (who, val) = arg.split_once('=').unwrap();
                    l.delegations.active_stakes.insert(address(who), stake(val));
                }
                "self" => {
                    let (who, val) = arg.split_once('=').unwrap();
                    let owner = address(who);
                    l.delegations.user_delegations.insert(
                        owner,
                        BTreeMap::from([(owner, self_delegation(val.parse().unwrap()))]),
                    );
                }
                _ => panic!("{line}"),
            }
        }
        if f[2] == "setup" || f[3] == "edit" {
            // The direct 0x4224b30 output: node115-staking's selection and projection (the variants change keys).
            let selected =
                l.state
                    .select_epoch_owners(&l.delegations.active_stakes, l.cap, &l.delegations);
            let weights = l.state.signer_weights(&selected);
            let want = f[5].strip_prefix("active=").unwrap();
            let keys_ok = weights.keys().copied().collect::<BTreeSet<_>>() == active_for(v, l);
            if map_text(&weights) != want || !keys_ok {
                bad.push(tag);
            }
            continue;
        }
        let (who, key) = f[2].split_once(':').unwrap();
        let voter = address(who);
        let key = key.as_bytes().to_vec();
        let calls = Cell::new(0u32);
        let reply = if v == Variant::Model {
            // The wired entry point, then the same vote on a copy through tracker_vote to count the builds.
            let mut copy = tracked.clone();
            let staking = TrackerStaking {
                stakes: &l.delegations.active_stakes,
                signer_set: &l.signer_set,
                signer_of: |o: &Address| l.state.validators.get(o).map(|r| r.profile.signer),
            };
            let counted = tracker_vote(
                &mut copy,
                key.clone(),
                NICHE_BASE,
                &voter,
                time,
                l.second,
                &staking,
                || {
                    calls.set(calls.get() + 1);
                    live_active_signers(&l.state, &l.delegations, l.cap)
                },
            );
            let r = tracker_vote_live(
                tracked,
                key.clone(),
                NICHE_BASE,
                &voter,
                time,
                l.second,
                &l.state,
                &l.delegations,
                l.cap,
                &l.signer_set,
            );
            assert_eq!(counted, r, "{tag}");
            assert_eq!(&copy, tracked, "{tag}");
            r
        } else {
            let staking = TrackerStaking {
                stakes: &l.delegations.active_stakes,
                signer_set: &l.signer_set,
                signer_of: |o: &Address| l.state.validators.get(o).map(|r| r.profile.signer),
            };
            tracker_vote(
                tracked,
                key.clone(),
                NICHE_BASE,
                &voter,
                time,
                l.second,
                &staking,
                || {
                    calls.set(calls.get() + 1);
                    active_for(v, l)
                },
            )
        };
        let result = match reply {
            Ok(b) => format!("ok:{}", b as u8),
            Err(DispatchError::Rejected(w)) => format!("err:{w:#x}"),
            Err(e) => format!("{e:?}"),
        };
        let entry = tracked.get(&key);
        // Chain 3 reads its protected set from the OnceLock, so verify.py cannot count builds there.
        let calls_ok = if l.mode == 3 {
            f[7] == "-"
        } else {
            calls.get().to_string() == f[7]
        };
        let ok = result == f[3]
            && tracked.len().to_string() == f[4]
            && match entry {
                None => f[5] == "-" && f[6] == "-",
                Some(e) => entry_matches(e, f[5]) && round_text(&e.round) == f[6],
            }
            && calls_ok;
        if !ok {
            bad.push(tag);
        }
    }
    (bad, rows)
}

#[test]
fn live_chain_matches_interpreted_node() {
    let (bad, rows) = disagreements(Variant::Model);
    assert_eq!(bad, Vec::<String>::new());
    assert_eq!(rows, 97);
    let count = |p: &str| {
        CHAIN
            .lines()
            .filter(|l| l.split('\t').nth(3) == Some(p))
            .count()
    };
    assert_eq!(
        (
            count("ok:1"),
            count("ok:0"),
            count("err:0x98"),
            count("err:0x95")
        ),
        (17, 29, 26, 1)
    );
    let setups = CHAIN
        .lines()
        .filter(|l| l.split('\t').nth(2) == Some("setup"))
        .count();
    assert_eq!(setups, 20);
}

#[test]
fn model_controls_are_detected() {
    for v in [
        Variant::CapIgnored,
        Variant::MinimumIgnored,
        Variant::ProtectedIgnored,
        Variant::OwnersNotSigners,
        Variant::NonZeroWeightsOnly,
        Variant::RankByCurrent,
    ] {
        let n = disagreements(v).0.len();
        println!("control {v:?}: {n} rows disagree");
        assert!(n > 0, "control {v:?} is not detected");
    }
}

#[test]
fn real_selector_chain_matches_interpreted_node() {
    let (bad, rows) = disagreements_in(SELECTORS, Variant::Model);
    assert_eq!(bad, Vec::<String>::new());
    assert_eq!(rows, 40);
    let count = |p: &str| {
        SELECTORS
            .lines()
            .filter(|l| l.split('\t').nth(3) == Some(p))
            .count()
    };
    assert_eq!((count("ok:1"), count("ok:0"), count("err:0x98")), (3, 11, 21));
    // Chain 3's builder reads selector B's set: with selector A's the wrapper key 66be52ec... is refused.
    let (bad_a, _) = disagreements_in(SELECTORS, Variant::SelectorA);
    println!("SelectorA control: {} rows disagree: {bad_a:?}", bad_a.len());
    assert!(!bad_a.is_empty() && bad_a.iter().all(|t| t.starts_with("chain3_")));
    for v in [Variant::ProtectedIgnored, Variant::MinimumIgnored, Variant::CapIgnored] {
        let n = disagreements_in(SELECTORS, v).0.len();
        println!("control {v:?} on the real-selector chain: {n} rows disagree");
        assert!(n > 0, "control {v:?} is not detected");
    }
}

/// Arm 21 through the dispatcher: each vote row of both chains as a D action (text = the row's key) from the voter,
/// through `Admission::handle` with a tracker context (bypass byte and enabled byte set, as verify.py sets them).
/// The reply, the entry count and the entry must be the interpreted node's.
fn arm21_disagreements(table: &str, skip_validator_check: bool, enabled: bool) -> Vec<String> {
    use action_dispatch::aliases::{AliasTable, Overrides};
    use action_dispatch::checks::TradingState;
    use action_dispatch::l1_vote::{VoteContext, VoteKey, VoteStaking, VoteTracker};
    use action_dispatch::selection::{ActionView, Admission, HandlerContext, HandlerResult};
    let time = TrackerTime {
        days: 739_604,
        secs: 45_296,
        nanos: 789_000_000,
    };
    let mut bad = vec![];
    let mut sc: Option<(Live, VoteTracker<VoteKey>)> = None;
    for line in table.lines().skip(1) {
        let f: Vec<&str> = line.split('\t').collect();
        if f[2] == "setup" {
            let l = live(f[3]);
            let tracker = VoteTracker {
                tracked: BTreeMap::new(),
                signer_fraction: l.second,
                enabled,
            };
            sc = Some((l, tracker));
            continue;
        }
        let (l, tracker) = sc.as_mut().unwrap();
        if f[3] == "edit" {
            let (kind, arg) = f[2].split_once(':').unwrap();
            let (who, val) = arg.split_once('=').unwrap_or((arg, arg));
            match kind {
                "cap" => l.cap = cap(arg),
                "stake" => {
                    l.delegations.active_stakes.insert(address(who), stake(val));
                }
                "self" => {
                    let owner = address(who);
                    l.delegations.user_delegations.insert(
                        owner,
                        BTreeMap::from([(owner, self_delegation(val.parse().unwrap()))]),
                    );
                }
                _ => panic!("{line}"),
            }
            continue;
        }
        let (who, key) = f[2].split_once(':').unwrap();
        let text = key.as_bytes();
        let context = HandlerContext {
            l1_vote: Some(VoteContext {
                tracker: std::mem::take(tracker).into(),
                staking: VoteStaking {
                    state: l.state.clone(),
                    delegations: l.delegations.clone(),
                    live_limit: l.cap,
                    signer_set: l.signer_set.clone(),
                    validators: BTreeSet::new(),
                    skip_validator_check,
                },
                time,
            }),
            ..HandlerContext::default()
        };
        let mut d = [0u8; 0xb8];
        d[..8].copy_from_slice(&(0x86u64 + 21).to_le_bytes());
        d[8..0x10].copy_from_slice(&NICHE_BASE.to_le_bytes());
        d[0x10..0x18].copy_from_slice(&(text.len() as u64).to_le_bytes());
        d[0x20..0x28].copy_from_slice(&(text.len() as u64).to_le_bytes());
        let action = ActionView {
            strings: &[(0x10, text)],
            ..ActionView::inline(&d)
        };
        let mut accounts = action_dispatch::accounts::AccountState::default();
        let (overrides, restricted, selector) =
            (BTreeMap::new(), BTreeSet::new(), Default::default());
        let mut state = TradingState::default();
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
            state: &mut state,
            accounts: &mut accounts,
        };
        let got = gate.handle(
            action,
            address(who),
            &context,
            |va, _| panic!("unexpected resolver {va:#x}"),
            |_| (),
        );
        let result = match got {
            Ok(HandlerResult::DigestVote { selected: false }) => "ok:0".to_string(),
            Ok(HandlerResult::Forwarded(())) => "ok:1".to_string(),
            Err(DispatchError::Rejected(w)) => format!("err:{w:#x}"),
            other => format!("{other:?}"),
        };
        *tracker = context.l1_vote.unwrap().tracker.into_inner();
        let entry = tracker.tracked.get(&VoteKey::D(text.to_vec()));
        let ok = result == f[3]
            && tracker.tracked.len().to_string() == f[4]
            && match entry {
                None => f[5] == "-" && f[6] == "-",
                Some(e) => entry_matches(e, f[5]) && round_text(&e.round) == f[6],
            };
        if !ok {
            bad.push(format!("{}/{}", f[0], f[1]));
        }
    }
    bad
}

#[test]
fn arm21_dispatch_replays_both_interpreted_chains() {
    for table in [CHAIN, SELECTORS] {
        assert_eq!(arm21_disagreements(table, true, true), Vec::<String>::new());
        // Wiring controls: without the bypass (empty validator set at +0x2d8) or with the tracker disabled, every
        // vote is refused with 0x98 and the rows that record disagree.
        assert!(!arm21_disagreements(table, false, true).is_empty());
        assert!(!arm21_disagreements(table, true, false).is_empty());
    }
}

/// The keys arm 21 builds from the action (vote offsets + 8): P and G with the same text and flag are separate
/// entries, Q and E read their inline fields, and an O vote is forwarded unrecorded.
#[test]
fn arm21_vote_keys_from_action_bytes() {
    use action_dispatch::l1_vote::{vote_key, VoteKey};
    use action_dispatch::selection::ActionView;
    let key = |word: u64, fill: &dyn Fn(&mut [u8; 0xb8]), text: &[u8]| {
        let mut d = [0u8; 0xb8];
        d[..8].copy_from_slice(&(0x86u64 + 21).to_le_bytes());
        d[8..0x10].copy_from_slice(&word.to_le_bytes());
        fill(&mut d);
        let strings = [(0x10, text)];
        let action = ActionView {
            strings: &strings,
            ..ActionView::inline(&d)
        };
        vote_key(&action).unwrap()
    };
    let with_text = |d: &mut [u8; 0xb8]| {
        d[0x20..0x28].copy_from_slice(&3u64.to_le_bytes());
        d[0x28] = 1;
        d[0x28..0x3c].copy_from_slice(&[0x77; 20]);
    };
    let t = b"abc".to_vec();
    assert_eq!(
        key(NICHE_BASE, &with_text, b"abc"),
        Some(VoteKey::D(t.clone()))
    );
    assert_eq!(
        key(NICHE_BASE + 2, &with_text, b"abc"),
        Some(VoteKey::C(t.clone(), [0x77; 20]))
    );
    assert_eq!(
        key(NICHE_BASE + 3, &with_text, b"abc"),
        Some(VoteKey::P(t.clone(), true))
    );
    assert_eq!(
        key(NICHE_BASE + 4, &with_text, b"abc"),
        Some(VoteKey::G(t.clone(), true))
    );
    let q = |d: &mut [u8; 0xb8]| {
        d[0x10] = 1;
        d[0x11..0x25].copy_from_slice(&[0x42; 20]);
    };
    assert_eq!(
        key(NICHE_BASE + 1, &q, b""),
        Some(VoteKey::Q([0x42; 20], true))
    );
    let e = |d: &mut [u8; 0xb8]| {
        d[0x10..0x18].copy_from_slice(&7u64.to_le_bytes());
        for (i, at) in [0x18, 0x2c, 0x40, 0x54].into_iter().enumerate() {
            d[at..at + 20].copy_from_slice(&[i as u8 + 1; 20]);
        }
    };
    assert_eq!(
        key(NICHE_BASE + 6, &e, b""),
        Some(VoteKey::E {
            token: 7,
            technical_staker: [1; 20],
            treasury_staker: [2; 20],
            treasury_evm_address: [3; 20],
            evm_rebalance_contract: [4; 20],
        })
    );
    assert_eq!(key(3, &|_| (), b""), None);
    assert_eq!(key(NICHE_BASE + 5, &|_| (), b""), None);
}
