//! Additional fields in the 176-byte post-apply execution message (0x4dfe6d0).
use super::{NvExecutionPublisher, NvExecutionSnapshot, NvExecutionUpdate};
use crate::{connections::ReplaySchedule, home_node::HomeNodeState};
use node115_base::l1_map::L1Map;
use node115_nested_certificate_decision::sigmap::Address;
use std::collections::{BTreeMap, BTreeSet};

/// Twelve copied bytes at the inner map value pointer. Only the first
/// word is tested during publication. The trailing bytes stay opaque.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecutionValue {
    pub first: u32,
    pub tail: [u8; 8],
}

type Lookup = L1Map<Address, ExecutionValue>;

/// The two live slices of a candidate ring, or the values in the first
/// nonempty node on the left edge of the tree, starting at the root.
/// The physical ring seam affects which inner lookup runs.
pub enum ExecutionCandidates<'a> {
    Ring(&'a [Lookup], &'a [Lookup]),
    Tree(&'a [Lookup]),
}

impl ExecutionCandidates<'_> {
    fn lookup(&self, local: &Address) -> Option<ExecutionValue> {
        // 0x53d794f selects the first slot past a wrap. Otherwise the
        // halving loop ends on the last live row of the first slice.
        let table = match self {
            Self::Ring(first, second) => second.first().or_else(|| first.last()),
            Self::Tree(node) => node.first(),
        }?;
        table.get(local).copied()
    }
}

/// Borrowed expanded-state fields used in addition to the two histories.
/// Candidates are in logical source order. A missing local identity skips
/// this map entirely, including when candidates are available.
pub struct ExecutionProjection<'a> {
    pub local: Option<Address>,
    pub candidates: &'a [(Address, ExecutionCandidates<'a>)],
    pub home: &'a HomeNodeState,
    pub excluded: &'a BTreeSet<Address>,
    pub additional: &'a BTreeSet<Address>,
    pub state_word: u64,
    pub state_flag: u8,
}

#[derive(Debug)]
pub struct ExecutionPublication {
    pub update: NvExecutionUpdate,
    pub keyed: Option<Lookup>,
    pub additional: BTreeSet<Address>,
    pub signers: BTreeSet<Address>,
    pub state_word: u64,
    pub state_flag: u8,
    pub excluded: BTreeSet<Address>,
}

impl ExecutionProjection<'_> {
    fn keyed(&self) -> Option<Lookup> {
        let local = self.local?;
        // 0x4d55e30 collects hits and keeps the last hit per outer key.
        let mut hits = BTreeMap::new();
        for (key, candidates) in self.candidates {
            if let Some(value) = candidates.lookup(&local) {
                hits.insert(*key, value);
            }
        }
        // In the second pass (0x5ba41c0), zero ends the sorted prefix.
        let mut out = L1Map::new();
        for (key, value) in hits {
            if value.first == 0 {
                break;
            }
            out.insert(key, value);
        }
        Some(out)
    }
}

impl NvExecutionPublisher {
    /// Publish the expanded message after the optional computed-IP refresh.
    /// The NV consumer uses only the update inside this message.
    pub fn publish_message(
        &mut self,
        state: NvExecutionSnapshot<'_>,
        fields: ExecutionProjection<'_>,
        schedule: &mut ReplaySchedule,
        send: impl FnOnce(ExecutionPublication) -> bool,
    ) -> bool {
        let excluded = fields.excluded.clone();
        let keyed = fields.keyed();
        // 0x57e71b0 takes a second address set and filters the signer
        // values at +0x3c, independently of local identity and weights.
        let additional = fields.additional.clone();
        let signers = fields
            .home
            .signers
            .iter()
            .filter_map(|(_, v)| (!excluded.contains(v)).then_some(*v))
            .collect();
        self.publish(state, schedule, |update| {
            send(ExecutionPublication {
                update,
                keyed,
                additional,
                signers,
                state_word: fields.state_word,
                state_flag: fields.state_flag,
                excluded,
            })
        })
    }
}
