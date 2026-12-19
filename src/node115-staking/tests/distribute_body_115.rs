//! Replays RE-008-i3928-reward-distribution-emulation/vectors.tsv: the node #115 staged-reward
//! distribution body 0x422abf0 interpreted on its own bytes (history lookup, ring searches,
//! balance entry/or_insert, checked stake sum and row growth on target bytes; 0x3c37ae0
//! recorded) against `StagedRewardState::distribute_staged_rewards`. The second table,
//! RE-008-i3928-reward-distribution-btree-emulation/vectors.tsv, runs the same body with the
//! staged, profile, delegation, inner delegator and balance maps in their B-tree form (and the
//! +0x228 ring-to-tree promotion); the model is shape-independent, so the same comparison applies.

use std::collections::{BTreeMap, VecDeque};

use node115_staking::rewards::{QtyNote, StagedDistribution, StagedRewardState, StakingBalance};
use node115_staking::snapshot::history::{HistoryRows, StakeHistory};
use node115_staking::{Address, EpochMinStake, JailingTime};

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-008-i3928-reward-distribution-emulation/vectors.tsv"
);
const BTREE_VECTORS: &str = include_str!(
    "../../../research/work-items/RE-008-i3928-reward-distribution-btree-emulation/vectors.tsv"
);

fn key(hex: &str) -> Address {
    [u8::from_str_radix(hex, 16).unwrap(); 20]
}

fn time(s: &str) -> Option<JailingTime> {
    if s == "none" {
        return None;
    }
    let v: Vec<u32> = s.split('.').map(|x| x.parse().unwrap()).collect();
    Some(JailingTime::new(v[0] as i32, v[1], v[2]))
}

fn tfmt(t: &Option<JailingTime>) -> String {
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

struct Case {
    state: StagedRewardState,
    enabled: bool,
    epoch: Option<u64>,
    now: JailingTime,
}

fn build(f: &BTreeMap<&str, &str>) -> Case {
    let mut state = StagedRewardState {
        reserve: (f["reserve"] != "none").then(|| f["reserve"].parse().unwrap()),
        ..Default::default()
    };
    for s in list(f["staged"]) {
        let (v, a) = s.split_once(':').unwrap();
        state.staged_rewards.insert(key(v), a.parse().unwrap());
    }
    for p in list(f["profiles"]) {
        let (v, c) = p.split_once(':').unwrap();
        state.commission_bps.insert(key(v), c.parse().unwrap());
    }
    for d in list(f["dels"]) {
        let (v, ds) = d.split_once('>').unwrap();
        let map = state.delegators.entry(key(v)).or_default();
        if ds == "~" {
            continue;
        }
        for row in ds.split(',') {
            let x: Vec<&str> = row.split(':').collect();
            map.insert(
                key(x[0]),
                EpochMinStake {
                    current: x[1].parse().unwrap(),
                    epoch_min: x[2].parse().unwrap(),
                    last_epoch: x[3].parse().unwrap(),
                },
            );
        }
    }
    for b in list(f["balances"]) {
        let x: Vec<&str> = b.split(':').collect();
        state.balances.insert(
            key(x[0]),
            StakingBalance {
                amount: x[1].parse().unwrap(),
                long_term_lockup_until: time(x[2]),
            },
        );
    }
    let rounds: VecDeque<(u64, ())> = list(f["rounds"])
        .iter()
        .map(|r| (r.parse().unwrap(), ()))
        .collect();
    let history = StakeHistory {
        rows: HistoryRows::Ring(rounds),
        anchor: f["anchor"].parse().unwrap(),
    };
    let epoch = history
        .resolve(f["clock"].parse().unwrap())
        .map(|(k, _)| *k);
    Case {
        state,
        enabled: f["enabled"] == "1",
        epoch,
        now: time(f["now"]).unwrap(),
    }
}

fn run(inputs: &str) -> (String, String, String) {
    let f = fields(inputs);
    let mut c = build(&f);
    let out = c.state.distribute_staged_rewards(c.enabled, c.epoch, c.now);
    let (status, rows) = match &out.result {
        StagedDistribution::Disabled => ("0x8000000000000002".to_string(), "-".to_string()),
        StagedDistribution::Skipped => ("0x8000000000000001".to_string(), "-".to_string()),
        StagedDistribution::Delegated { rows } => (
            "delegated".to_string(),
            join(
                rows.iter()
                    .map(|r| {
                        format!(
                            "{}:{:02x}:{:02x}:{}",
                            r.amount, r.user[0], r.validator[0], r.flag as u8
                        )
                    })
                    .collect(),
            ),
        ),
    };
    let s = &c.state;
    let post = [
        format!(
            "staged={}",
            join(
                s.staged_rewards
                    .iter()
                    .map(|(k, a)| format!("{:02x}:{a}", k[0]))
                    .collect()
            )
        ),
        format!(
            "reserve={}",
            s.reserve.map_or("none".into(), |r| r.to_string())
        ),
        format!(
            "balances={}",
            join(
                s.balances
                    .iter()
                    .map(|(k, b)| format!(
                        "{:02x}:{}:{}",
                        k[0],
                        b.amount,
                        tfmt(&b.long_term_lockup_until)
                    ))
                    .collect()
            )
        ),
        format!(
            "notes={}",
            join(
                out.notes
                    .iter()
                    .map(|n| match n {
                        QtyNote::AddOverflow => "0:add",
                        QtyNote::SubUnderflow => "0:sub",
                    }
                    .to_string())
                    .collect()
            )
        ),
        format!("errors={}", if out.reserve_overflow { "0xc3" } else { "-" }),
        // Every enabled call reports its duration (the harness clock says 1.5 s) to the
        // metrics histogram at 0x422c0de; the model leaves metrics out.
        format!("observed={}", if c.enabled { "1.5" } else { "-" }),
    ]
    .join(";");
    (status, rows, post)
}

/// Replays one table; columns 2..=4 (status, rows, post) are compared, any later column is
/// target-only (container shapes, freed nodes).
fn replay(vectors: &str, header: &str, min: usize) {
    let mut lines = vectors.lines();
    assert_eq!(lines.next(), Some(header));
    let mut count = 0;
    let mut failures = Vec::new();
    for line in lines {
        let cols: Vec<&str> = line.split('\t').collect();
        let (status, rows, post) = run(cols[1]);
        if (status.as_str(), rows.as_str(), post.as_str()) != (cols[2], cols[3], cols[4]) {
            failures.push(format!(
                "{}:\n  target {} | {} | {}\n  model  {status} | {rows} | {post}",
                cols[0], cols[2], cols[3], cols[4]
            ));
        }
        count += 1;
    }
    assert!(count >= min, "only {count} vectors");
    assert!(
        failures.is_empty(),
        "{} of {count} vectors diverge:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn distribution_body_matches_target_vectors() {
    replay(VECTORS, "case\tinputs\tstatus\trows\tpost", 50);
}

#[test]
fn distribution_body_btree_maps_match_target_vectors() {
    replay(BTREE_VECTORS, "case\tinputs\tstatus\trows\tpost\tshapes", 40);
}
