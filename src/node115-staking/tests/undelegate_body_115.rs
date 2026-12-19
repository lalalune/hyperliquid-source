//! Replays RE-008-i3928-undelegate-emulation/vectors.tsv: node #115 `delegate_or_undelegate`
//! 0x3c34fd0 entered directly and interpreted on its own bytes in mode 0 (checked undelegate),
//! mode 1 and other values other than 0 and 2 (unchecked undelegate) and mode 2 with the lockup
//! byte clear, with 0x4221510, 0x42258d0, the self-undelegation disable tail and every callee they
//! reach executed, over ring and B-tree state maps, against `DelegationState::delegate_or_undelegate_at`.

use std::collections::{BTreeMap, VecDeque};

use node115_staking::snapshot::history::{HistoryRows, StakeHistory};
use node115_staking::snapshot::membership::StakeRow;
use node115_staking::{
    ActiveValidatorStake, Address, DelegationMode, DelegationState, EpochMinStake, JailingTime,
    StakingChain, UserDelegation, ValidatorDelegationInfo,
};

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-008-i3928-undelegate-emulation/vectors.tsv");
const HEADER: &str = "case\tinputs\tstatus\tpost\tshapes";

/// Target rows whose qty recorder 0x4524e40 reports a saturation (`0:sub` from 0x4221510 /
/// 0x42258d0, `0:add` from the balance credit at 0x4221a59). The model saturates the same values
/// but keeps no count of these reports, so only their `notes` field is excluded.
const UNMODELLED_NOTES: &[&str] = &[
    "u0_record_missing",
    "u0_validator_row_missing",
    "u0_total_saturates",
    "u0_record_saturates",
    "u0_balance_saturates",
    "u0_active_saturates",
];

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

/// The block mode word +0 and the word +8: 2 delegates (lockup byte = bit 0 of +8, `testb $0x1`
/// at 0x3c3517c, `andb $0x1` at 0x3c35934); 0 is the checked undelegate with the minimum
/// self-delegation in +8 (0x42217b7); every other value is the unchecked undelegate.
fn mode(raw: u64, arg: u64) -> DelegationMode {
    match raw {
        2 => DelegationMode::Delegate {
            no_lockup: arg & 1 == 1,
        },
        0 => DelegationMode::Undelegate {
            min_self_delegation: arg,
        },
        _ => DelegationMode::UncheckedUndelegate,
    }
}

fn run(inputs: &str) -> (String, String) {
    let f: BTreeMap<&str, &str> = inputs
        .split(';')
        .map(|kv| kv.split_once('=').unwrap())
        .collect();
    let mut s = DelegationState {
        native_token_exists: true,
        min_self_delegation_for_delegations: num(f["min308"]),
        ..Default::default()
    };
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
                registered_at: JailingTime::new(0, 0, 0),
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
    let result = s.delegate_or_undelegate_at(
        chain(f["chain"]),
        time(f["now"]).unwrap(),
        key(call[3]),
        key(call[4]),
        num(call[2]),
        mode(num(call[0]), num(call[1])),
        Some((&history, num(f["clock"]))),
    );
    let status = match result {
        Ok(()) => "0x1a2".to_string(),
        Err(e) => format!("{:#x}", e.native_tag()),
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

fn strip_notes(post: &str) -> String {
    post.split(';')
        .filter(|kv| !kv.starts_with("notes="))
        .collect::<Vec<_>>()
        .join(";")
}

#[test]
fn undelegate_modes_match_target_vectors() {
    let mut lines = VECTORS.lines();
    assert_eq!(lines.next(), Some(HEADER));
    let mut count = 0;
    let mut by_status: BTreeMap<String, usize> = BTreeMap::new();
    let mut failures = Vec::new();
    for line in lines {
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 5, "{line}");
        let (status, post) = run(cols[1]);
        // B-tree rows are named <form>_tree_<ring case> / tree_<ring case>; the ring case decides.
        let ring = [
            "large_tree_",
            "large_ring_",
            "outer_tree_",
            "outer_ring_",
            "edge_inner_tree_",
            "edge_inner_ring_",
            "edge_tree_",
            "edge_ring_",
            "tree_",
        ]
        .iter()
        .find_map(|p| cols[0].strip_prefix(p))
        .unwrap_or(cols[0]);
        let target_notes = cols[3].split(';').find(|kv| kv.starts_with("notes="));
        let (want, got) = if UNMODELLED_NOTES.contains(&ring) {
            assert_ne!(
                target_notes,
                Some("notes=-"),
                "{}: listed but has no notes",
                cols[0]
            );
            (strip_notes(cols[3]), strip_notes(&post))
        } else {
            (cols[3].to_string(), post)
        };
        if (status.as_str(), got.as_str()) != (cols[2], want.as_str()) {
            failures.push(format!(
                "{}:\n  target {} | {}\n  model  {} | {}",
                cols[0], cols[2], want, status, got
            ));
        }
        *by_status.entry(cols[2].to_string()).or_default() += 1;
        count += 1;
    }
    assert!(count >= 100, "only {count} vectors");
    for tag in ["0x1a2", "0x10d", "0x10e", "0x145", "0x10c", "0x95", "0x9b"] {
        assert!(by_status.contains_key(tag), "no {tag} vector");
    }
    assert!(
        failures.is_empty(),
        "{} of {count} vectors diverge:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
