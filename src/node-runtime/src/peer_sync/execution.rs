//! Execution history updates consumed by the companion to forward_client_blocks.
//! The same mutex protects both histories and the execution watermark.

use super::NvExecution;
use crate::{Chain, connections::ReplaySchedule, home_node::HomeNodeState};
use node115_base::scheduled::Task;
use node115_nested_certificate_decision::{
    Context as CertificateContext,
    history::{Rounds, StakeHistory},
    sigmap::Address,
    stake::{StakeMap, StakeSet},
};
use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    future::poll_fn,
    net::Ipv4Addr,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

/// The part of the proposer state that is separate from the stake history.
/// Both queries share StakeHistory's warning counter and execution round.
#[derive(Debug, Default)]
pub struct NvProposers {
    pub jailed: BTreeMap<u64, BTreeSet<Address>>,
    pub base: u64,
    pub extra_members: BTreeSet<Address>,
}

/// Active fields of the message read by the poll at 0x5a820d0.
#[derive(Debug, Default)]
pub struct NvExecutionUpdate {
    pub jailed: Vec<(u64, BTreeSet<Address>)>,
    pub stakes: Vec<(u64, StakeSet)>,
    pub execution: u64,
}

/// Checkpoint or post-apply view for the replay worker. Histories are in logical forward
/// order, with a wrapped ring already joined at its seam. A missing stake
/// payload represents a zero word at source row +0x30. Present payloads
/// are the projected sets returned by 0x4dff980.
pub struct NvExecutionSnapshot<'a> {
    pub jailed: &'a [(u64, BTreeSet<Address>)],
    pub stakes: &'a [(u64, Option<StakeSet>)],
    pub execution: u64,
    pub order: Option<&'a [Option<Ipv4Addr>]>,
    pub interval_ms: u64,
}

impl NvExecutionSnapshot<'_> {
    // 0x2cbff63 passes inactive bounds to 0x2af6580. A zero cutoff
    // would incorrectly exclude round zero during initialization.
    fn update(&self, cutoff: Option<&NvExecutionPublisher>) -> NvExecutionUpdate {
        NvExecutionUpdate {
            jailed: self
                .jailed
                .iter()
                .rev()
                .take_while(|(r, _)| cutoff.is_none_or(|c| *r > c.jailed_through))
                .cloned()
                .collect(),
            stakes: self
                .stakes
                .iter()
                .rev()
                .take_while(|(r, _)| cutoff.is_none_or(|c| *r > c.stakes_through))
                .filter_map(|(r, set)| Some((*r, set.as_ref()?.clone())))
                .collect(),
            execution: self.execution,
        }
    }

    /// Create the shared state and seed the publisher before launching
    /// the NV workers. The pair is read at checkpoint +0x18 and +0x20.
    pub fn initialize(
        &self,
        pair: [u64; 2],
        home: &HomeNodeState,
        schedule: &mut ReplaySchedule,
    ) -> (NvExecution<NvProposers>, NvExecutionPublisher) {
        // Only resolved signers enter the extra membership set.
        let extra_members = home
            .execution_keys()
            .iter()
            .filter_map(|key| home.signers.get(key).copied())
            .collect();
        // 0x2cbfead indexes the f64 table at 0x458800 with the raw chain tag.
        let fraction: f64 = match home.chain {
            Chain::Local => panic!("invalid chain"),
            Chain::Sandbox => 0.0,
            Chain::Testnet => 0.001,
            Chain::Mainnet => 0.6,
        };
        let mut live = NvExecution {
            context: CertificateContext {
                pair,
                quorum_fraction_bits: fraction.to_bits(),
            },
            proposers: NvProposers {
                base: pair[1],
                extra_members,
                ..Default::default()
            },
            history: StakeHistory::new(Rounds::tree([]), pair[1], pair[1], 0),
        };
        live.apply_update(&self.update(None));
        let publisher = NvExecutionPublisher::start(&live, schedule, self.order, self.interval_ms);
        (live, publisher)
    }
}

/// Independent history cutoffs saved across calls to 0x4dfe6d0.
#[derive(Debug)]
pub struct NvExecutionPublisher {
    pub jailed_through: u64,
    pub stakes_through: u64,
}

fn valid_ring<T>(rows: &[T], head: usize, len: usize) -> bool {
    len <= rows.len() && (head < rows.len() || (head == 0 && rows.is_empty()))
}

impl NvExecutionPublisher {
    /// Initialize from the histories shared with the NV workers. 0x595c600
    /// uses the maximum live key of each history or zero for an empty one.
    pub fn start(
        initial: &NvExecution<NvProposers>,
        schedule: &mut ReplaySchedule,
        order: Option<&[Option<Ipv4Addr>]>,
        interval_ms: u64,
    ) -> Self {
        schedule.order = order.unwrap_or_default().to_vec();
        schedule.interval_ms = interval_ms;
        let jailed = initial.proposers.jailed.last_key_value().map(|(&r, _)| r);
        let stakes = match &initial.history.rounds {
            Rounds::Tree(rows) => rows.last_key_value().map(|(&r, _)| r),
            Rounds::Ring { rows, head, len } => {
                if valid_ring(rows, *head, *len) {
                    let (front, tail) = rows.split_at(*head);
                    tail.iter().chain(front).take(*len).map(|row| row.0).max()
                } else {
                    None
                }
            }
        };
        Self {
            jailed_through: jailed.unwrap_or_default(),
            stakes_through: stakes.unwrap_or_default(),
        }
    }

    /// Publish once per applied block, including when both histories stop
    /// immediately. The callback reports whether the queue accepted the
    /// update. A closed receiver leaves the new cutoffs and schedule in place.
    pub fn publish(
        &mut self,
        state: NvExecutionSnapshot<'_>,
        schedule: &mut ReplaySchedule,
        send: impl FnOnce(NvExecutionUpdate) -> bool,
    ) -> bool {
        let update = state.update(Some(self));
        // 0x4dff366..0x4dff47b compares all selected keys. Only included
        // rows advance a cutoff, even if a skipped row has a larger key.
        if let Some(round) = update.jailed.iter().map(|row| row.0).max() {
            self.jailed_through = round;
        }
        if let Some(round) = update.stakes.iter().map(|row| row.0).max() {
            self.stakes_through = round;
        }
        // 0x4dff610 replaces this pair before the queue permit is tested.
        schedule.order = state.order.unwrap_or_default().to_vec();
        schedule.interval_ms = state.interval_ms;
        send(update)
    }
}

// Both stake history arms (0x5ad02bb, 0x5ad0329) call 0x582e850.
// Its VecDeque clone starts at zero and copies only the live rows.
fn copy_stake(snapshot: &StakeSet) -> StakeSet {
    let StakeMap::Ring { rows, head, len } = &snapshot.stakes else {
        return snapshot.clone();
    };
    if !valid_ring(rows, *head, *len) {
        // Preserve the previous behavior for malformed host views.
        return snapshot.clone();
    }
    let (front, tail) = rows.split_at(*head);
    let live = tail.iter().chain(front).take(*len).copied().collect();
    StakeSet {
        stakes: StakeMap::Ring {
            rows: live,
            head: 0,
            len: *len,
        },
        validators: snapshot.validators.clone(),
        validator_count: snapshot.validator_count,
    }
}

// 0x5acfd40 and 0x5ad0110 both leave an occupied slot unchanged.
// Evict the smallest rounds after traversing the entire input slice.
fn merge<T>(history: &mut BTreeMap<u64, T>, updates: &[(u64, T)], copy: impl Fn(&T) -> T) {
    for (round, value) in updates {
        match history.entry(*round) {
            // Both occupied arms clone the stored snapshot and immediately release
            // that copy (0x5acfe48 -> 0x5acff46 and 0x5ad0329 -> 0x5ad01db).
            Entry::Occupied(stored) => drop(copy(stored.get())),
            Entry::Vacant(slot) => {
                slot.insert(copy(value));
            }
        }
    }
    while history.len() > 30 {
        history.pop_first();
    }
}

impl NvExecution<NvProposers> {
    /// An older execution round can still supply missing history entries.
    /// Preserve both base rounds, the warning counter and the extra members.
    pub fn apply_update(&mut self, update: &NvExecutionUpdate) {
        // Normalize valid wrapped input to the ordered provider representation
        // before mutating proposer history; never include stale rows outside the live range.
        if let Rounds::Ring { rows, head, len } = &mut self.history.rounds {
            let normalized = if valid_ring(rows, *head, *len) {
                // The #115 merge at 0x5ad0110 transfers existing stake buffers
                // through promotion and pruning. Only incoming or duplicate
                // snapshots take the clone paths.
                rows.rotate_left(*head);
                Rounds::tree(std::mem::take(rows).into_iter().take(*len))
            } else {
                Rounds::tree([])
            };
            self.history.rounds = normalized;
        }
        merge(&mut self.proposers.jailed, &update.jailed, Clone::clone);
        let Rounds::Tree(stakes) = &mut self.history.rounds else {
            unreachable!()
        };
        merge(stakes, &update.stakes, copy_stake);
        self.history.execution = self.history.execution.max(update.execution);
    }

    /// The input and its channel are released outside the critical section.
    /// The mutex is held only while merging a ready update.
    pub async fn apply_execution_state(
        state: &Mutex<Self>,
        mut receive: impl FnMut(&mut Context<'_>) -> Poll<Option<NvExecutionUpdate>>,
    ) {
        while let Some(update) = poll_fn(&mut receive).await {
            state
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .apply_update(&update);
        }
    }

    /// At 0x5a81ed0 the execution task starts first. The block worker
    /// retains the same state after the execution receiver closes.
    /// The submitter implements the optional-name handoff at 0x15d6ef0.
    pub fn launch(
        state: Arc<Mutex<Self>>,
        named: bool,
        receive: impl FnMut(&mut Context<'_>) -> Poll<Option<NvExecutionUpdate>> + Send + 'static,
        forward: impl FnOnce(Arc<Mutex<Self>>) -> Task,
        mut submit: impl FnMut(Option<&'static str>, Task),
    ) {
        let updates = Arc::clone(&state);
        submit(
            named.then_some("nv_stream_apply_execution_state"),
            Box::pin(async move { Self::apply_execution_state(&updates, receive).await }),
        );
        submit(
            named.then_some("nv_stream_forward_client_blocks"),
            forward(state),
        );
    }
}

#[cfg(test)]
mod ownership;
