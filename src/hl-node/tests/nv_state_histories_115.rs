//! Differential tests for node #115 `nv_state` histories:
//! - `0x420b900` (`JailedSignersTracker::record_snapshot`, hardfork restore `0x3c12946`)
//! - `0x420bba0` (`JailedSignersTracker::tick`, end-of-block `0x3c3fb29`)
//! - `0x420b9c0` (`EpochTracker::record_snapshot` cloning `S+0xdb8` into `row + 0x30`)
//!
//! Replays every vector from `research/work-items/RE-012-i11360-nv-state-histories-w1/vectors.tsv`
//! against `hl_node::epochs::EpochTracker`, and verifies end-to-end `nv_state` historical
//! isolation across live mutations and checkpoint reload.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use action_wire::Address;
use global_constants::ChainName;
use hl_node::engine::NodeEngine;
use hl_node::epochs::EpochTracker;
use hl_node::nv_state;
use node115_consensus::nested_certificate::history::Rounds;
use node115_staking::delegation::{ActiveValidatorStake, DelegationState};
use node115_staking::jailing::JailingTime;
use node115_staking::snapshot::history::{HistoryRows, StakeHistory};
use node115_staking::snapshot::membership::StakeRow;
use node115_staking::validator_lifecycle::{RegisteredValidator, ValidatorProfileInput};

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-012-i11360-nv-state-histories-w1/vectors.tsv"
);

fn addr(id: u8) -> Address {
    let mut out = [0u8; 20];
    out[19] = id;
    out
}

fn parse_set(s: &str) -> BTreeSet<Address> {
    let inner = s.trim().trim_start_matches('[').trim_end_matches(']').trim();
    if inner.is_empty() {
        return BTreeSet::new();
    }
    inner.split(',').map(|tok| addr(tok.trim().parse::<u8>().unwrap())).collect()
}

fn fmt_set(set: &BTreeSet<Address>) -> String {
    let ids: Vec<String> = set.iter().map(|a| a[19].to_string()).collect();
    format!("[{}]", ids.join(","))
}

fn fmt_jailed(map: &BTreeMap<u64, BTreeSet<Address>>) -> String {
    map.iter().map(|(r, s)| format!("{r}:{}", fmt_set(s))).collect::<Vec<_>>().join(";")
}

fn fmt_stake(epochs: &EpochTracker) -> String {
    epochs
        .rows()
        .into_iter()
        .map(|(r, row)| {
            let lim = row.limit.map_or_else(|| "-".to_string(), |v| v.to_string());
            let vals = epochs.row_validators.get(&r).map(fmt_set).unwrap_or_else(|| "[]".into());
            format!("{r}:{lim}:{vals}")
        })
        .collect::<Vec<_>>()
        .join(";")
}

#[test]
fn replays_all_115_nv_state_history_vectors() {
    let mut count = 0usize;
    for line in VECTORS.lines().skip(1) {
        if line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 8, "bad vector row: {line}");
        let (name, kind, initial, param, n_keep, live, round, expected) = (
            cols[0],
            cols[1],
            cols[2],
            cols[3],
            cols[4].parse::<usize>().unwrap(),
            parse_set(cols[5]),
            cols[6].parse::<u64>().unwrap(),
            cols[7],
        );

        let actual = match kind {
            "jailed_record" | "jailed_tick" => {
                let mut jailed_history = BTreeMap::new();
                if !initial.is_empty() {
                    for part in initial.split(';') {
                        let (r, set) = part.split_once(':').unwrap();
                        jailed_history.insert(r.parse::<u64>().unwrap(), parse_set(set));
                    }
                }
                let mut epochs = EpochTracker {
                    jailed_history,
                    jailed_period: param.parse::<u64>().unwrap(),
                    jailed_n_keep: n_keep,
                    ..Default::default()
                };
                if kind == "jailed_record" {
                    epochs.record_jailed_snapshot(round, &live);
                } else {
                    epochs.tick_jailed_history(round, &live);
                }
                fmt_jailed(&epochs.jailed_history)
            }
            "stake_record" => {
                let mut rows = Vec::new();
                let mut row_validators = BTreeMap::new();
                if !initial.is_empty() {
                    for part in initial.split(';') {
                        let mut parts = part.splitn(3, ':');
                        let r = parts.next().unwrap().parse::<u64>().unwrap();
                        let lim_s = parts.next().unwrap();
                        let lim = if lim_s == "-" { None } else { Some(lim_s.parse::<usize>().unwrap()) };
                        let vals = parse_set(parts.next().unwrap());
                        rows.push((r, StakeRow { limit: lim, active: BTreeMap::new() }));
                        row_validators.insert(r, vals);
                    }
                }
                let limit = if param == "-" { None } else { Some(param.parse::<usize>().unwrap()) };
                let mut epochs = EpochTracker {
                    history: StakeHistory { rows: HistoryRows::Ring(rows.into()), anchor: 0 },
                    period: 10,
                    n_keep,
                    limit,
                    row_validators,
                    ..Default::default()
                };
                epochs.record_stake_snapshot(round, &DelegationState::default(), &live);
                fmt_stake(&epochs)
            }
            other => panic!("unexpected vector kind {other}"),
        };

        assert_eq!(actual, expected, "mismatch on #115 vector {name}");
        count += 1;
    }
    assert_eq!(count, 15);
}

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "hl-nv-state-hist-115-{tag}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn nv_state_preserves_historical_validators_and_jailed_signers_across_mutations_and_restart() {
    let dir = TempDir::new("e2e");
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap();

    let (o1, o2, o3) = (addr(1), addr(2), addr(3));
    let (s1, s2, s3) = (addr(11), addr(12), addr(13));
    let at = JailingTime::new(739_000, 0, 0);

    // Register 3 validators with equal stake.
    for (owner, signer) in [(o1, s1), (o2, s2), (o3, s3)] {
        let profile = ValidatorProfileInput {
            node_ip: [192, 0, 2, 1],
            name: "test".into(),
            description: String::new(),
            commission_bps: 0,
            disable_delegations: false,
            signer,
        };
        engine.validators_mut().validators.insert(
            owner,
            RegisteredValidator {
                profile,
                registered_at: at,
                last_signer_or_ip_change: at,
                total_delegated: 0,
            },
        );
        engine.delegations_mut().active_stakes.insert(
            owner,
            ActiveValidatorStake { epoch_min_stake: 100, current_stake: 100 },
        );
    }

    // Configure epoch + jailed snapshot policies (interval=10, n_keep=4).
    {
        let mut epochs = engine.epochs_mut();
        epochs.period = 10;
        epochs.n_keep = 4;
        epochs.jailed_period = 10;
        epochs.jailed_n_keep = 4;
    }

    // Round 0: l1_validators = {o1, o2}, jailed = {s1}.
    engine.l1_validators_mut().members = [o1, o2].into();
    engine.validators_mut().jailed_signers = [s1].into();
    let live_delegations = engine.delegations().clone();
    let live_l1 = engine.l1_validators().members.clone();
    let live_jailed = engine.validators().jailed_signers.clone();
    {
        let mut epochs = engine.epochs_mut();
        epochs.record_stake_snapshot(0, &live_delegations, &live_l1);
        epochs.record_jailed_snapshot(0, &live_jailed);
    }

    // Round 10: l1_validators mutates to {o2, o3} (o1 removed, o3 added) and jailed mutates to {s2}.
    engine.l1_validators_mut().members = [o2, o3].into();
    engine.validators_mut().jailed_signers = [s2].into();
    let live_l1 = engine.l1_validators().members.clone();
    let live_jailed = engine.validators().jailed_signers.clone();
    {
        let mut epochs = engine.epochs_mut();
        epochs.record_stake_snapshot(10, &live_delegations, &live_l1);
        epochs.tick_jailed_history(10, &live_jailed);
    }

    // Live state mutates AGAIN to empty l1_validators and jailed = {s3} (no new snapshot taken).
    engine.l1_validators_mut().members.clear();
    engine.validators_mut().jailed_signers = [s3].into();

    // Persist checkpoint & reload into a fresh NodeEngine to prove ledger round-trip.
    engine.persist_checkpoint().unwrap();
    drop(engine);
    let reloaded = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap();

    let (state, publisher) = nv_state::from_checkpoint(&reloaded).unwrap();
    assert_eq!((publisher.stakes_through, publisher.jailed_through), (10, 10));

    // Historical jailed rows survive intact despite live jailed_signers now being {s3}.
    assert_eq!(
        state.proposers.jailed,
        [(0, [s1].into()), (10, [s2].into())].into()
    );

    // Historical stake rows retain their exact round-0 ({s1, s2}) and round-10 ({s2, s3})
    // validator signer sets despite live l1_validators now being empty.
    let Rounds::Tree(rounds) = &state.history.rounds else {
        panic!("expected tree rounds");
    };
    assert_eq!(rounds[&0].validators, [s1, s2].into());
    assert_eq!(rounds[&10].validators, [s2, s3].into());
}
