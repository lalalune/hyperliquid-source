//! What this node verifies `Client` blocks with, read from its own state.
//!
//! Node #115 builds the same value from a checkpoint at `0x2cbfd10` and updates
//! it after each block (`0x4dfe6d0`). The projection rules are those of
//! `node_runtime::peer_sync`; this module only supplies the state fields
//! (`S` is the state, `S+0xd88` its `c_staking`):
//!
//! | #115 field | Here |
//! | --- | --- |
//! | `S+0x18`, `S+0x20` hard fork version and round | `BINARY_HARDFORK_VERSION`, `epochs.history.anchor` |
//! | `S+0x30` last round | `latest_round` |
//! | `S+0xdd0` rows: limit, stakes `+0x10` (first word) | `epochs.history` |
//! | rows: address set `+0x30`, a copy of `S+0xdb8` | `l1_validators.members`, the live set |
//! | `S+0xe58` profiles, signer at `+0x3c` | `validators.validators` |
//! | `S+0xe78` indexed twice, `S+0x1090` | `delegations` |
//! | `S+0xed8` rows, copies of `S+0xf08` (`0x420b900`) | one row at the hard fork round from `jailed_signers` |
//!
//! The last two are the values #115 has right after a hard fork restore. This
//! engine does not keep the older copies.

use std::collections::{BTreeMap, BTreeSet};

use node_runtime::Chain;
use node_runtime::connections::ReplaySchedule;
use node_runtime::home_node::HomeNodeState;
use node_runtime::peer_sync::{
    NvExecution, NvExecutionPublisher, NvExecutionSnapshot, NvProposers, NvStakeSnapshot,
};

use crate::engine::{BINARY_HARDFORK_VERSION, NodeEngine};

/// Whether the state has the stakes that #115 checks a quorum against.
/// `Local` has none (`0x4224ca0` panics with "invalid chain").
pub fn has_stakes(engine: &NodeEngine) -> bool {
    !matches!(engine.chain().into(), Chain::Local) && !engine.epochs().rows().is_empty()
}

fn with_snapshot<T>(
    engine: &NodeEngine,
    read: impl FnOnce(&HomeNodeState, NvExecutionSnapshot<'_>) -> T,
) -> T {
    let (epochs, delegations) = (engine.epochs(), engine.delegations());
    let mut home = HomeNodeState::new(engine.chain().into());
    for (&owner, validator) in &engine.validators().validators {
        home.signers.insert(owner, validator.profile.signer);
    }
    let own_stake: BTreeMap<_, _> = delegations
        .validator_delegators
        .iter()
        .filter_map(|(owner, delegators)| Some((*owner, delegators.get(owner)?.current)))
        .collect();
    let stakes: Vec<_> = epochs
        .rows()
        .into_iter()
        .map(|(round, row)| {
            let snapshot = NvStakeSnapshot {
                limit: row.limit.map(|limit| limit as u64),
                weights: row
                    .active
                    .iter()
                    .map(|(v, stake)| (*v, stake.epoch_min_stake))
                    .collect(),
                validators: engine.l1_validators().members.clone(),
            };
            (
                round,
                snapshot.history_value(&home, delegations.self_delegation_requirement, &own_stake),
            )
        })
        .collect();
    let jailed: [(u64, BTreeSet<_>); 1] = [(
        epochs.history.anchor,
        engine.validators().jailed_signers.clone(),
    )];
    read(
        &home,
        NvExecutionSnapshot {
            jailed: &jailed,
            stakes: &stakes,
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
            let pair = [BINARY_HARDFORK_VERSION, engine.epochs().history.anchor];
            snapshot.initialize(pair, home, &mut ReplaySchedule::default())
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
