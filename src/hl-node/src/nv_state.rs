//! What this node verifies `Client` blocks with, read from its own state.
//!
//! Node #115 builds the same value from a checkpoint at `0x2cbfd10` and updates
//! it after each block (`0x4dfe6d0`). The projection rules are those of
//! `node_runtime::peer_sync`; this module only supplies the state fields
//! (`S` is the state, `S+0xd88` its `c_staking`):
//!
//! | #115 field | Here |
//! | --- | --- |
//! | `S+0x18`, `S+0x20` hard fork version and round | `NodeEngine::hardfork_pair` |
//! | `S+0x30` last round | `latest_round` |
//! | `S+0xdd0` rows: limit, stakes `+0x10` (first word) | `epochs.history` |
//! | rows: address set `+0x30`, a copy of `S+0xdb8` (`0x420b9c0`) | `epochs.row_validators` (falls back to live `l1_validators.members`) |
//! | `S+0xe58` profiles, signer at `+0x3c` | `validators.validators` |
//! | `S+0xe78` indexed twice, `S+0x1090` | `delegations` |
//! | `S+0xed8` rows, copies of `S+0xf08` (`0x420b900`, `0x420bba0`) | `epochs.jailed_history` (falls back to anchor row from live `jailed_signers`) |

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use action_wire::Address;
use node_runtime::Chain;
use node_runtime::connections::ReplaySchedule;
use node_runtime::home_node::HomeNodeState;
use node_runtime::peer_sync::{
    ExecutionProjection, NvExecution, NvExecutionPublisher, NvExecutionSnapshot, NvProposers,
    NvStakeSnapshot, PeerIpSource, PeerRules,
};
use node115_base::l1_map::L1Map;
use node115_staking::delegation::ActiveValidatorStake;

use crate::engine::NodeEngine;

/// Whether the state has the stakes that #115 checks a quorum against.
/// `Local` has none (`0x4224ca0` panics with "invalid chain").
pub fn has_stakes(engine: &NodeEngine) -> bool {
    !matches!(engine.chain().into(), Chain::Local) && !engine.epochs().rows().is_empty()
}

/// The chain and the signers of the validators.
pub fn home(engine: &NodeEngine) -> HomeNodeState {
    let mut home = HomeNodeState::new(engine.chain().into());
    for (&owner, validator) in &engine.validators().validators {
        home.signers.insert(owner, validator.profile.signer);
    }
    home
}

fn own_stake(engine: &NodeEngine) -> BTreeMap<Address, u64> {
    let delegators = engine.delegations().validator_delegators.iter();
    delegators.filter_map(|(owner, of)| Some((*owner, of.get(owner)?.current))).collect()
}

fn stakes(
    validators: &BTreeSet<Address>,
    limit: Option<usize>,
    active: &BTreeMap<Address, ActiveValidatorStake>,
) -> NvStakeSnapshot {
    NvStakeSnapshot {
        limit: limit.map(|limit| limit as u64),
        weights: active.iter().map(|(v, stake)| (*v, stake.epoch_min_stake)).collect(),
        validators: validators.clone(),
    }
}

/// `0x5b2aa70`: the IPs in the state of all signers that have stake now or had
/// it in one of the last two rows. #115 replaces some of them by addresses of
/// its own networks (`0x64fdf90`), which this node does not do.
pub fn node_ips(
    engine: &NodeEngine,
    home: &HomeNodeState,
    ip_by_key: &BTreeMap<Address, Ipv4Addr>,
) -> L1Map<Address, Ipv4Addr> {
    let (epochs, delegations) = (engine.epochs(), engine.delegations());
    let live_members = &engine.l1_validators().members;
    let rows = epochs.rows().into_iter().map(|(round, row)| {
        let members = epochs.row_validators.get(&round).unwrap_or(live_members);
        stakes(members, row.limit, &row.active)
    });
    let projection = ExecutionProjection {
        local: None,
        candidates: &[],
        home,
        excluded: &BTreeSet::new(),
        additional: &BTreeSet::new(),
        state_word: 0,
        state_flag: 0,
    };
    let source = PeerIpSource {
        ip_by_key,
        current: &stakes(live_members, epochs.limit, &delegations.active_stakes),
        history: &rows.collect::<Vec<_>>(),
        minimum: delegations.self_delegation_requirement,
        self_delegations: &own_stake(engine),
    };
    projection.computed_ips(source, &PeerRules { allowed: &L1Map::new(), pairs: &[] }).by_signer
}

fn with_snapshot<T>(
    engine: &NodeEngine,
    read: impl FnOnce(&HomeNodeState, NvExecutionSnapshot<'_>) -> T,
) -> T {
    let (epochs, delegations) = (engine.epochs(), engine.delegations());
    let live_members = &engine.l1_validators().members;
    let (home, own_stake) = (home(engine), own_stake(engine));
    let rows: Vec<_> = epochs
        .rows()
        .into_iter()
        .map(|(round, row)| {
            let members = epochs.row_validators.get(&round).unwrap_or(live_members);
            let snapshot = stakes(members, row.limit, &row.active);
            (
                round,
                snapshot.history_value(&home, delegations.self_delegation_requirement, &own_stake),
            )
        })
        .collect();
    let jailed: Vec<(u64, BTreeSet<Address>)> = if epochs.jailed_history.is_empty() {
        vec![(epochs.history.anchor, engine.validators().jailed_signers.clone())]
    } else {
        epochs.jailed_history.iter().map(|(&round, set)| (round, set.clone())).collect()
    };
    read(
        &home,
        NvExecutionSnapshot {
            jailed: &jailed,
            stakes: &rows,
            execution: engine.latest_round(),
            order: None,
            interval_ms: 0,
        },
    )
}

/// `0x2cbfd10`. `None` for a state without stakes.
pub fn from_checkpoint(
    engine: &NodeEngine,
) -> Option<(NvExecution<NvProposers>, NvExecutionPublisher)> {
    has_stakes(engine).then(|| {
        with_snapshot(engine, |home, snapshot| {
            snapshot.initialize(engine.hardfork_pair(), home, &mut ReplaySchedule::default())
        })
    })
}

/// `0x4dfe6d0`, after blocks have been applied. Rows that are already known
/// stay as they are.
pub fn publish(
    engine: &NodeEngine,
    publisher: &mut NvExecutionPublisher,
    execution: &mut NvExecution<NvProposers>,
) {
    with_snapshot(engine, |_, snapshot| {
        publisher.publish(snapshot, &mut ReplaySchedule::default(), |update| {
            execution.apply_update(&update);
            true
        });
    });
}
