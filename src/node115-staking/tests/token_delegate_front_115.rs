//! Replays RE-008-i3928-token-delegate-emulation/vectors.tsv: the node #115 TokenDelegate front end
//! 0x2c68bb0 interpreted on its own bytes (mode choice, registration time 0x3c3a0b0, per-chain
//! protected set 0x46f40b0/0x46f3fc0 + 0x243c970, one-Julian-year deadline 0x3d66200) with
//! 0x3c34fd0 and everything below it executed, against `DelegationState::handle_token_delegate_at`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::panic::{AssertUnwindSafe, catch_unwind};

use node115_staking::snapshot::history::{HistoryRows, StakeHistory};
use node115_staking::snapshot::membership::StakeRow;
use node115_staking::{
    ActiveValidatorStake, Address, DelegationState, EpochMinStake, JailingTime, StakingChain,
    UserDelegation, ValidatorDelegationInfo,
};

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-008-i3928-token-delegate-emulation/vectors.tsv");
const HEADER: &str = "case\tinputs\tstatus\tpost\tshapes";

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
    let v: Vec<i64> = s.split('.').map(|x| x.parse().unwrap()).collect();
    Some(JailingTime::new(v[0] as i32, v[1] as u32, v[2] as u32))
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

fn chain(s: &str) -> StakingChain {
    match s {
        "0" => StakingChain::Local,
        "1" => StakingChain::Sandbox,
        "2" => StakingChain::Testnet,
        "3" => StakingChain::Mainnet,
        other => panic!("chain {other}"),
    }
}

fn run(inputs: &str) -> (String, String) {
    let f: BTreeMap<&str, &str> = inputs
        .split(';')
        .map(|kv| kv.split_once('=').unwrap())
        .collect();
    // [exchange+0x1090] (0x2c68dbb) is [state+0x308] (0x3c35862): the state is exchange+0xd88.
    let required = num(f["req"]);
    let mut s = DelegationState {
        native_token_exists: f["token"] == "1",
        self_delegation_requirement: required,
        min_self_delegation_for_delegations: required,
        ..Default::default()
    };
    let registered: BTreeMap<Address, JailingTime> = list(f["reg"])
        .into_iter()
        .map(|r| {
            let (k, t) = r.split_once(':').unwrap();
            (key(k), time(t).unwrap())
        })
        .collect();
    // The set behind the chain's lazy static (chain 1 -> 0x64fdb50, 2 -> 0x64fdb70, 3 -> 0x64fdb90).
    for entry in list(f["sets"]) {
        let (ch, keys) = entry.split_once('>').unwrap();
        if ch == f["chain"] {
            s.permanent_self_delegation_validators =
                keys.split(',').map(key).collect::<BTreeSet<_>>();
        }
    }
    for a in list(f["active"]) {
        let x: Vec<&str> = a.split(':').collect();
        s.active_stakes.insert(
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
    // One ValidatorDelegationInfo per `+0x288` row; a missing `+0xd0` row reads as an enabled
    // profile (0x3c351b3 and 0x3c35247 both continue at 0x3c35492).
    for r in list(f["runtime"]) {
        let (k, v) = r.split_once(':').unwrap();
        s.validators.insert(
            key(k),
            ValidatorDelegationInfo {
                profile_disabled: profiles.get(&key(k)) == Some(&1),
                delegations_disabled: v != "0",
                registered_at: registered[&key(k)],
            },
        );
    }
    let mut lockups = BTreeMap::new();
    for b in list(f["balances"]) {
        let x: Vec<&str> = b.split(':').collect();
        s.user_balances.insert(key(x[0]), num(x[1]));
        lockups.insert(key(x[0]), time(x[2]));
    }
    for p in list(f["pending"]) {
        let (k, v) = p.split_once(':').unwrap();
        s.pending_withdrawals.insert(key(k), num(v));
    }
    for d in list(f["dlg"]) {
        let (u, ds) = d.split_once('>').unwrap();
        let map = s.user_delegations.entry(key(u)).or_default();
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
        s.validator_total_delegated.insert(key(x[0]), num(x[1]));
        let map = s.validator_delegators.entry(key(x[0])).or_default();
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
    let call: Vec<&str> = f["call"].split(':').collect();
    let before = s.clone();
    let result = catch_unwind(AssertUnwindSafe(|| {
        s.handle_token_delegate_at(
            chain(f["chain"]),
            time(f["now"]).unwrap(),
            key(call[2]),
            key(call[3]),
            num(call[1]),
            call[0].parse().unwrap(),
            Some((&history, num(f["clock"]))),
        )
    }));
    let status = match result {
        Ok(Ok(())) => "0x1a2".to_string(),
        Ok(Err(e)) => format!("{:#x}", e.native_tag()),
        Err(payload) => {
            // The target panics before writing anything; so must the model.
            assert_eq!(s, before, "state changed before the panic");
            format!("panic:{}", payload.downcast_ref::<&str>().unwrap())
        }
    };
    let post = [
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
        "notes=-".to_string(),
        format!(
            "runtime={}",
            join(
                s.validators
                    .iter()
                    .map(|(k, v)| format!("{:02x}:{}", k[0], v.delegations_disabled as u8))
                    .collect()
            )
        ),
    ];
    (status, post.join(";"))
}

#[test]
fn token_delegate_front_matches_target_vectors() {
    let mut lines = VECTORS.lines();
    assert_eq!(lines.next(), Some(HEADER));
    let mut count = 0;
    let mut by_status: BTreeMap<String, usize> = BTreeMap::new();
    let mut failures = Vec::new();
    for line in lines {
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 5, "{line}");
        assert!(
            cols[3].contains(";notes=-;"),
            "{}: unexpected qty reports",
            cols[0]
        );
        let (status, post) = run(cols[1]);
        if (status.as_str(), post.as_str()) != (cols[2], cols[3]) {
            failures.push(format!(
                "{}:\n  target {} | {}\n  model  {} | {}",
                cols[0], cols[2], cols[3], status, post
            ));
        }
        *by_status.entry(cols[2].to_string()).or_default() += 1;
        count += 1;
    }
    assert!(count >= 45, "only {count} vectors");
    for tag in [
        "0x1a2",
        "0x145",
        "0x95",
        "0x10a",
        "0x33",
        "panic:invalid chain",
    ] {
        assert!(by_status.contains_key(tag), "no {tag} vector");
    }
    assert!(
        failures.is_empty(),
        "{} of {count} vectors diverge:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
