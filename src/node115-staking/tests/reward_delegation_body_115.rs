//! Replays RE-008-i3928-reward-delegation-emulation/vectors.tsv: the node #115 reward-delegation
//! loop 0x3c37ae0 interpreted on its own bytes with 0x3c34fd0 and every callee it reaches executed
//! (front checks, history lookup, +0x228 entry, 0x4221f40 commit, 0x4225a30, ring inserts and
//! growth, the local map's ring -> B-tree conversion), against `DelegationState::delegate_rewards`.
//! Rows whose entry is 0x422abf0 start at the staged-reward distribution body and run through
//! 0x3c37ae0 on target bytes; they go through `StagedRewardState::distribute_staged_rewards` and
//! then `delegate_rewards` on the rows it returns.
//! The second table, RE-008-i3928-reward-delegation-btree-emulation/vectors.tsv, runs the same
//! chain with the +0x10, +0xd0, +0xf0, +0x110, +0x268, +0x288 maps and the inner maps as B-trees;
//! the model holds `BTreeMap`s, so the same comparison applies (its `shapes` column is target-only).

use std::collections::{BTreeMap, VecDeque};

use node115_staking::rewards::{
    QtyNote, RewardDelegation, StagedDistribution, StagedRewardState, StakingBalance,
};
use node115_staking::snapshot::history::{HistoryRows, StakeHistory};
use node115_staking::snapshot::membership::StakeRow;
use node115_staking::{
    ActiveValidatorStake, Address, DelegationMode, DelegationState, EpochMinStake, JailingTime,
    StakingChain, UserDelegation, ValidatorDelegationInfo,
};

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-008-i3928-reward-delegation-emulation/vectors.tsv"
);
const HEADER: &str = "case\tentry\tinputs\tresult\trows\ttags\tpost";
const BTREE_VECTORS: &str = include_str!(
    "../../../research/work-items/RE-008-i3928-reward-delegation-btree-emulation/vectors.tsv"
);

fn key(hex: &str) -> Address {
    [u8::from_str_radix(hex, 16).unwrap(); 20]
}

fn num(s: &str) -> u64 {
    s.parse().unwrap()
}

fn time(s: &str) -> Option<JailingTime> {
    if s == "none" {
        return None;
    }
    let v: Vec<u32> = s.split('.').map(|x| x.parse().unwrap()).collect();
    Some(JailingTime::new(v[0] as i32, v[1], v[2]))
}

fn tfmt(t: Option<JailingTime>) -> String {
    match t {
        Some(t) => format!("{}.{}.{}", t.major, t.seconds, t.nanos),
        None => "none".into(),
    }
}

fn list(s: &str) -> Vec<&str> {
    if s == "-" {
        Vec::new()
    } else {
        s.split('+').collect()
    }
}

fn inner(s: &str) -> Vec<&str> {
    if s == "~" {
        Vec::new()
    } else {
        s.split(',').collect()
    }
}

fn join(items: Vec<String>) -> String {
    if items.is_empty() {
        "-".into()
    } else {
        items.join("+")
    }
}

fn fields(s: &str) -> BTreeMap<&str, &str> {
    s.split(';').map(|kv| kv.split_once('=').unwrap()).collect()
}

fn chain(s: &str) -> StakingChain {
    match s {
        "0" => StakingChain::Local,
        "1" => StakingChain::Sandbox,
        "2" => StakingChain::Testnet,
        "3" => StakingChain::Mainnet,
        other => panic!("chain {other}"),
    }
}

struct Case {
    live: DelegationState,
    staged: StagedRewardState,
    history: StakeHistory<StakeRow>,
    clock: u64,
    chain: StakingChain,
    now: JailingTime,
    /// Raw 56-byte rows: (amount, user, validator, byte +0x30).
    rows: Vec<(u64, Address, Address, u8)>,
}

fn build(f: &BTreeMap<&str, &str>) -> Case {
    let mut live = DelegationState {
        native_token_exists: true,
        ..Default::default()
    };
    let mut staged = StagedRewardState {
        reserve: (f["reserve"] != "none").then(|| num(f["reserve"])),
        ..Default::default()
    };
    for a in list(f["active"]) {
        let x: Vec<&str> = a.split(':').collect();
        live.active_stakes.insert(
            key(x[0]),
            ActiveValidatorStake {
                epoch_min_stake: num(x[1]),
                current_stake: num(x[2]),
            },
        );
    }
    let profiles: BTreeMap<Address, u8> = list(f["profiles"])
        .into_iter()
        .map(|p| {
            let (k, v) = p.split_once(':').unwrap();
            (key(k), v.parse().unwrap())
        })
        .collect();
    // The model keeps one ValidatorDelegationInfo per `+0x288` row; a missing `+0xd0` row
    // reads as an enabled profile (RE-010-node115-delegate-refusal-frontier).
    for r in list(f["runtime"]) {
        let (k, v) = r.split_once(':').unwrap();
        live.validators.insert(
            key(k),
            ValidatorDelegationInfo {
                profile_disabled: profiles.get(&key(k)) == Some(&1),
                delegations_disabled: v != "0",
                registered_at: JailingTime::new(0, 0, 0),
            },
        );
    }
    for b in list(f["balances"]) {
        let x: Vec<&str> = b.split(':').collect();
        live.user_balances.insert(key(x[0]), num(x[1]));
        staged.balances.insert(
            key(x[0]),
            StakingBalance {
                amount: num(x[1]),
                long_term_lockup_until: time(x[2]),
            },
        );
    }
    for p in list(f["pending"]) {
        let (k, v) = p.split_once(':').unwrap();
        live.pending_withdrawals.insert(key(k), num(v));
    }
    for d in list(f["dlg"]) {
        let (u, ds) = d.split_once('>').unwrap();
        let map = live.user_delegations.entry(key(u)).or_default();
        for row in inner(ds) {
            let x: Vec<&str> = row.split(':').collect();
            map.insert(
                key(x[0]),
                UserDelegation {
                    amount: num(x[1]),
                    locked_until: time(x[2]).unwrap(),
                },
            );
        }
    }
    for v in list(f["vals"]) {
        let x: Vec<&str> = v.splitn(3, '>').collect();
        live.validator_total_delegated.insert(key(x[0]), num(x[1]));
        let map = live.validator_delegators.entry(key(x[0])).or_default();
        for row in inner(x[2]) {
            let y: Vec<&str> = row.split(':').collect();
            map.insert(
                key(y[0]),
                EpochMinStake {
                    current: num(y[1]),
                    epoch_min: num(y[2]),
                    last_epoch: num(y[3]),
                },
            );
        }
    }
    // 0x422abf0 reads the same `+0x110` map as the delegator stakes it splits pools by.
    staged.delegators = live.validator_delegators.clone();
    for s in list(f["staged"]) {
        let (k, v) = s.split_once(':').unwrap();
        staged.staged_rewards.insert(key(k), num(v));
    }
    // Commission lives in the `+0xd0` profile row (profile +0x30); no row, no commission entry.
    for c in list(f["commission"]) {
        let (k, v) = c.split_once(':').unwrap();
        if profiles.contains_key(&key(k)) {
            staged.commission_bps.insert(key(k), num(v));
        }
    }
    let rounds: VecDeque<(u64, StakeRow)> = list(f["rounds"])
        .iter()
        .map(|r| {
            (
                num(r),
                StakeRow {
                    limit: None,
                    active: BTreeMap::new(),
                },
            )
        })
        .collect();
    let history = StakeHistory {
        rows: HistoryRows::Ring(rounds),
        anchor: num(f["anchor"]),
    };
    let rows = list(f["rows"])
        .into_iter()
        .map(|r| {
            let x: Vec<&str> = r.split(':').collect();
            (num(x[0]), key(x[1]), key(x[2]), x[3].parse().unwrap())
        })
        .collect();
    Case {
        live,
        staged,
        history,
        clock: num(f["clock"]),
        chain: chain(f["chain"]),
        now: time(f["now"]).unwrap(),
        rows,
    }
}

/// What 0x3c37ae0 hands to `delegate_rewards`: rows up to the first byte 2 at +0x30
/// (0x3c37b9e), the key flag being that byte's low bit (0x3c37bed).
fn decode_rows(raw: &[(u64, Address, Address, u8)]) -> Vec<RewardDelegation> {
    raw.iter()
        .take_while(|r| r.3 != 2)
        .map(|r| RewardDelegation {
            amount: r.0,
            user: r.1,
            validator: r.2,
            flag: r.3 & 1 == 1,
        })
        .collect()
}

fn tag(result: Result<(), node115_staking::DelegationError>) -> String {
    match result {
        Ok(()) => "0x1a2".into(),
        Err(e) => format!("{:#x}", e.native_tag()),
    }
}

struct Outcome {
    result: String,
    rows: String,
    tags: String,
    post: String,
}

fn run(entry: &str, inputs: &str) -> Outcome {
    let f = fields(inputs);
    let mut c = build(&f);
    let history = Some((&c.history, c.clock));
    let mut rows_col = "-".to_string();
    let mut dist_notes = Vec::new();
    let mut e2e = None;
    let rows = if entry == "0x422abf0" {
        let epoch = c.history.resolve(c.clock).map(|(k, _)| *k);
        let out = c.staged.distribute_staged_rewards(true, epoch, c.now);
        dist_notes = out.notes.clone();
        e2e = Some(out.reserve_overflow);
        match out.result {
            StagedDistribution::Delegated { rows } => {
                // The distribution credits +0x228 before 0x3c37ae0 reads it (0x422b83e, 0x422bd14).
                for (k, b) in &c.staged.balances {
                    c.live.user_balances.insert(*k, b.amount);
                }
                rows_col = join(
                    rows.iter()
                        .map(|r| {
                            format!(
                                "{}:{:02x}:{:02x}:{}",
                                r.amount, r.user[0], r.validator[0], r.flag as u8
                            )
                        })
                        .collect(),
                );
                Some(rows)
            }
            StagedDistribution::Skipped => None,
            StagedDistribution::Disabled => panic!("e2e rows are enabled"),
        }
    } else {
        Some(decode_rows(&c.rows))
    };
    let before_alerts = c.live.add_overflow_alerts;
    let (result, tags) = match rows {
        None => ("0x8000000000000001".to_string(), "-".to_string()),
        Some(rows) => {
            // Per-row outcome of each 0x3c34fd0 call, replayed on a copy of the state as it stands
            // before that row (the target records the status at 0x3c381f5).
            let mut probe = c.live.clone();
            let mut tags = Vec::new();
            for r in &rows {
                tags.push(tag(probe.delegate_or_undelegate_at(
                    c.chain,
                    c.now,
                    r.user,
                    r.validator,
                    r.amount,
                    DelegationMode::Delegate { no_lockup: true },
                    history,
                )));
            }
            let totals = c.live.delegate_rewards(c.chain, c.now, rows, history);
            assert_eq!(
                probe, c.live,
                "per-row replay and delegate_rewards disagree"
            );
            let entries: Vec<String> = totals
                .iter()
                .map(|((u, fl), v)| format!("{:02x}:{}:{v}", u[0], *fl as u8))
                .collect();
            // The local L1Map is a ring up to 64 keys; the 65th distinct key converts it to a
            // B-tree (0x3c37d90, 0x388b2b0). The model's BTreeMap has no shape.
            let shape = if totals.len() > 64 { "btree" } else { "ring" };
            (format!("{shape}:{}", join(entries)), join(tags))
        }
    };
    let s = &c.live;
    let lockups: BTreeMap<Address, Option<JailingTime>> = c
        .staged
        .balances
        .iter()
        .map(|(k, b)| (*k, b.long_term_lockup_until))
        .collect();
    let mut post = vec![
        format!(
            "active={}",
            join(
                s.active_stakes
                    .iter()
                    .map(|(k, a)| format!("{:02x}:{}:{}", k[0], a.epoch_min_stake, a.current_stake))
                    .collect()
            )
        ),
        format!(
            "balances={}",
            join(
                s.user_balances
                    .iter()
                    .map(|(k, a)| format!(
                        "{:02x}:{a}:{}",
                        k[0],
                        tfmt(lockups.get(k).copied().flatten())
                    ))
                    .collect()
            )
        ),
        format!(
            "dlg={}",
            join(
                s.user_delegations
                    .iter()
                    .map(|(u, m)| {
                        let rows: Vec<String> = m
                            .iter()
                            .map(|(v, d)| {
                                format!("{:02x}:{}:{}", v[0], d.amount, tfmt(Some(d.locked_until)))
                            })
                            .collect();
                        format!(
                            "{:02x}>{}",
                            u[0],
                            if rows.is_empty() {
                                "~".into()
                            } else {
                                rows.join(",")
                            }
                        )
                    })
                    .collect()
            )
        ),
        format!(
            "vals={}",
            join(
                s.validator_delegators
                    .iter()
                    .map(|(v, m)| {
                        let rows: Vec<String> = m
                            .iter()
                            .map(|(u, r)| {
                                format!(
                                    "{:02x}:{}:{}:{}",
                                    u[0], r.current, r.epoch_min, r.last_epoch
                                )
                            })
                            .collect();
                        format!(
                            "{:02x}>{}>{}",
                            v[0],
                            s.validator_total_delegated.get(v).copied().unwrap_or(0),
                            if rows.is_empty() {
                                "~".into()
                            } else {
                                rows.join(",")
                            }
                        )
                    })
                    .collect()
            )
        ),
        // Saturation reports of the delegation commit and the local sum are not modelled
        // (README); only the distribution's are compared, and only on rows that have none of
        // the former.
        format!(
            "notes={}",
            join(
                dist_notes
                    .iter()
                    .map(|n| match n {
                        QtyNote::AddOverflow => "0:add",
                        QtyNote::SubUnderflow => "0:sub",
                    }
                    .to_string())
                    .collect()
            )
        ),
    ];
    if e2e.is_some() {
        post.push(format!(
            "staged={}",
            join(
                c.staged
                    .staged_rewards
                    .iter()
                    .map(|(k, a)| format!("{:02x}:{a}", k[0]))
                    .collect()
            )
        ));
        post.push(format!(
            "reserve={}",
            c.staged.reserve.map_or("none".into(), |r| r.to_string())
        ));
    }
    let mut drops: Vec<String> = Vec::new();
    if e2e == Some(true) {
        drops.push("0xc3".into());
    }
    for _ in before_alerts..s.add_overflow_alerts {
        drops.push("0xc3".into());
    }
    post.push(format!("drops={}", join(drops)));
    Outcome {
        result,
        rows: rows_col,
        tags,
        post: post.join(";"),
    }
}

/// Target rows whose delegation commit or local sum reports a saturation: the model keeps no
/// count of those reports, so their `notes` field is excluded from the comparison.
const UNMODELLED_NOTES: &[&str] = &["key_sum_overflows", "delegation_saturates"];

fn strip_notes(post: &str) -> String {
    post.split(';')
        .filter(|kv| !kv.starts_with("notes="))
        .collect::<Vec<_>>()
        .join(";")
}

/// The container shape of `+0x228` after the call (rows with a B-tree `+0x228` input): the
/// model's `BTreeMap` has no shape, so the field is checked against the input and dropped.
fn strip_shape(name: &str, post: &str) -> String {
    let mut kept = Vec::new();
    for kv in post.split(';') {
        match kv.strip_prefix("shape228=") {
            Some(shape) => assert!(shape == "ring" || shape == "btree", "{name}: shape {shape}"),
            None => kept.push(kv),
        }
    }
    kept.join(";")
}

fn replay(vectors: &str, header: &str, min: usize, min_e2e: usize) {
    let mut lines = vectors.lines();
    assert_eq!(lines.next(), Some(header));
    let mut count = 0;
    let mut e2e = 0;
    let mut failures = Vec::new();
    for line in lines {
        let cols: Vec<&str> = line.split('\t').collect();
        let out = run(cols[1], cols[2]);
        let target_post = strip_shape(cols[0], cols[6]);
        // B-tree rows are named <shape>_<ring case>; the ring case decides.
        let unmodelled = UNMODELLED_NOTES
            .iter()
            .any(|n| cols[0] == *n || cols[0].ends_with(&format!("_{n}")));
        let (want_post, got_post) = if unmodelled {
            assert_ne!(
                cols[6].split(';').find(|kv| kv.starts_with("notes=")),
                Some("notes=-"),
                "{}: listed as reporting but has no notes",
                cols[0]
            );
            (strip_notes(&target_post), strip_notes(&out.post))
        } else {
            (target_post, out.post.clone())
        };
        if (
            out.result.as_str(),
            out.rows.as_str(),
            out.tags.as_str(),
            got_post.as_str(),
        ) != (cols[3], cols[4], cols[5], want_post.as_str())
        {
            failures.push(format!(
                "{}:\n  target {} | {} | {} | {}\n  model  {} | {} | {} | {}",
                cols[0],
                cols[3],
                cols[4],
                cols[5],
                want_post,
                out.result,
                out.rows,
                out.tags,
                got_post
            ));
        }
        count += 1;
        e2e += usize::from(cols[1] == "0x422abf0");
    }
    assert!(
        count >= min && e2e >= min_e2e,
        "only {count} vectors ({e2e} end to end)"
    );
    assert!(
        failures.is_empty(),
        "{} of {count} vectors diverge:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn reward_delegation_body_matches_target_vectors() {
    replay(VECTORS, HEADER, 50, 15);
}

#[test]
fn reward_delegation_body_btree_maps_match_target_vectors() {
    replay(BTREE_VECTORS, &format!("{HEADER}\tshapes"), 40, 10);
}
