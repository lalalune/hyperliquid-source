//! GossipArtifact policy snapshot reader matching Node #115 `0x2a51460` and `0x4fc08b0`.
use crate::lock::*;
use sampler::User;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

/// 0x38-byte gossip policy projection cloned under the read guard in `node/src/artifact.rs`.
#[repr(C)]
#[derive(Debug, PartialEq)]
pub struct GossipPolicy {
    pub oqf: Option<f64>,
    pub signers: L1Map<User, User>,
    pub fraction: f64,
}

impl Clone for GossipPolicy {
    #[inline]
    fn clone(&self) -> Self {
        let signers = self.signers.clone();
        let fraction = self.fraction;
        let oqf = self.oqf;
        Self { oqf, signers, fraction }
    }
}

/// 0x40-byte locked state in `GossipArtifacts`.
#[repr(C)]
pub struct ArtifactState {
    pub policy: GossipPolicy,
    pub index: u64,
}

#[inline(never)]
pub(crate) fn snapshot_policy(l: &Lock<ArtifactState>, site: Site) -> GossipPolicy {
    l.compute_read(|g| g.policy.clone(), site)
}

#[inline(never)]
pub fn snapshot_scope(id: &Id, l: &Lock<ArtifactState>, site: &Site) -> GossipPolicy {
    if !id.1 {
        return snapshot_policy(l, *site);
    }
    let held = black_box(id.0);
    let r = snapshot_policy(l, *site);
    black_box(held);
    r
}

pub fn keep() {
    black_box(snapshot_scope as *const ());
}
