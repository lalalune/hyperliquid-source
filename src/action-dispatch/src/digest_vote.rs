//! Node #115 VoteL1Hash and VoteAbciDigest inner handlers. Both construct
//! the same signed tuple, then pass the verified vote to different trackers.
use crate::{
    admission::TIMED_ROUTER_MAX_CWITHDRAW_WORD,
    selection::{DispatchError, HandlerContext},
    set_referrer::Moment,
};
use action_wire::{recover::recover_address, Address};
use l1_shared::chain_ext::{is_chain_privileged_address, ChainKind};
use node115_consensus::signing::{verification_primitives, RecoveryContext};
use node115_digest_support_gate::supports;
use node115_digest_vote_admission::{admission_for, Admission, Candidate, Digest, Snapshot, Voter};
use node115_staking::ValidatorKey;
use std::{collections::BTreeMap, sync::OnceLock};

/// Input to 0x27606d0 or 0x2760bc0 after the signature and height checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DigestVote<'a> {
    pub height: u64,
    pub digest: &'a [u8; 32],
    pub signature: &'a [u8; 65],
}

/// Shared with gossip state verification at 0x2ad87fc and 0x5647226.
pub use node115_abci_blake3::compute_vote_digest as vote_digest;

/// Shared call to 0x1536a90 and the subsequent 20-byte identity check.
pub(crate) fn recover_signer(
    signature: &[u8; 65],
    message: &[u8; 32],
) -> Result<Address, DispatchError> {
    static CURVE: OnceLock<RecoveryContext> = OnceLock::new();
    let curve = CURVE.get_or_init(|| verification_primitives().curve);
    recover_address(curve, signature, message).map_err(|_| DispatchError::Rejected(0x7e))
}

pub(crate) fn verify_signer(
    signature: &[u8; 65],
    message: &[u8; 32],
    caller: Address,
) -> Result<(), DispatchError> {
    if recover_signer(signature, message)? != caller {
        return Err(DispatchError::Rejected(0x12e));
    }
    Ok(())
}

impl<'a> DigestVote<'a> {
    /// The payload starts eight bytes after the central action tag.
    /// Recovery errors precede signer mismatch, which precedes overflow.
    pub(crate) fn verified(payload: &'a [u8], caller: Address) -> Result<Self, DispatchError> {
        use DispatchError::{Overflow, Truncated};
        let payload = payload.get(..105).ok_or(Truncated)?;
        let digest = payload[..32].try_into().unwrap();
        let height = u64::from_le_bytes(payload[32..40].try_into().unwrap());
        let signature = payload[40..].try_into().unwrap();
        let message = vote_digest(height, digest);
        verify_signer(signature, &message, caller)?;
        if height >= TIMED_ROUTER_MAX_CWITHDRAW_WORD {
            return Err(Overflow(height));
        }
        Ok(Self {
            height,
            digest,
            signature,
        })
    }
}

/// The two key families store the same signature independently. Native slots
/// are 72 bytes, including seven bytes beyond the recovery byte.
#[derive(Debug, Default)]
pub struct Signatures {
    pub by_key: BTreeMap<ValidatorKey, [u8; 65]>,
    pub by_address: BTreeMap<Address, [u8; 65]>,
}

/// The marker at +0x90 and optional digest at +0x91..+0xb2.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Boundary {
    pub sealed: bool,
    pub digest: Option<Digest>,
}

/// Logical state of the two 0xb8-byte instances. The admission snapshot
/// indexes the stored signatures. Insertion and pruning update both together.
#[derive(Debug, Default)]
pub struct Tracker {
    heights: Snapshot,
    signatures: BTreeMap<(u64, Digest), Signatures>,
    /// +0x38. A zero fraction skips the second support gate.
    pub fraction: f64,
    /// +0x60. This schedule is separate from the +0x18 candidate map.
    pub selected_at: BTreeMap<u64, Moment>,
    pub watermark: u64,
    pub boundary: Boundary,
}

impl Tracker {
    pub fn heights(&self) -> &Snapshot {
        &self.heights
    }

    pub fn signatures(&self, height: u64, digest: Digest) -> Option<&Signatures> {
        self.signatures.get(&(height, digest))
    }

    pub(crate) fn vote(
        &mut self,
        payload: &[u8],
        caller: Address,
        context: &HandlerContext,
        epochs: Option<&crate::force_epoch::Epochs>,
    ) -> Result<bool, DispatchError> {
        let vote = DigestVote::verified(payload, caller)?;
        self.record(vote, caller, context, epochs)
    }

    fn record(
        &mut self,
        vote: DigestVote<'_>,
        caller: Address,
        context: &HandlerContext,
        epochs: Option<&crate::force_epoch::Epochs>,
    ) -> Result<bool, DispatchError> {
        // Both +0xd0 scans (0x3c3a3f0 and 0x3c3d240) stop at the first
        // matching value. The first lookup checks the chain's address set
        // even if the height will not match the subsequent boundary test.
        let address = context
            .validator_signers
            .iter()
            .find_map(|(&address, &signer)| (signer == caller).then_some(address));
        let privileged = if let Some(address) = address {
            let mode = context.mode_b9a;
            let chain = ChainKind::from_byte(mode).ok_or(DispatchError::InvalidChain(mode))?;
            is_chain_privileged_address(chain, &address)
                .map_err(|_| DispatchError::InvalidChain(mode))?
        } else {
            false
        };
        let boundary = vote.height == context.current_height;
        let member = address.filter(|a| context.validators.contains(a));
        let snapshots = crate::force_epoch::selected(epochs, &context.snapshots);
        let active = snapshots.snapshot_for_epoch(snapshots.active_epoch).ok();
        // 0x36ca5b0 retains the last matching key in epoch history.
        let key = active.and_then(|s| s.key_for_signer(&caller));
        // Preflight the detached clock before committing a member vote.
        // The native exchange always supplies this field at +0x60.
        let marker = privileged && boundary && !self.boundary.sealed;
        if member.is_none() && key.is_none() {
            if marker {
                self.boundary.digest = Some(*vote.digest);
            }
            return if privileged {
                Ok(false)
            } else {
                Err(DispatchError::Rejected(0x95))
            };
        }
        let now = context.now.ok_or(DispatchError::MissingTime)?;
        if marker {
            self.boundary.digest = Some(*vote.digest);
        }
        let weights: BTreeMap<_, _> = active
            .into_iter()
            .flat_map(|s| &s.entries)
            .map(|entry| (entry.key, entry.stake))
            .collect();
        let supported = |candidate: &Candidate| {
            supports(
                &weights,
                &candidate.keys32,
                self.fraction,
                &context.validators,
                context.validators.len() as u64,
                &candidate.keys20,
            )
        };

        // 0x28aeac0 / 0x28b2f10 process the key first. The address may
        // therefore hit a candidate that did not exist on handler entry.
        let mut selected = false;
        for voter in [key.map(Voter::Key32), member.map(Voter::Key20)]
            .into_iter()
            .flatten()
        {
            let eligible = match voter {
                Voter::Key32(k) => weights.contains_key(&k),
                Voter::Key20(a) => context.validators.contains(&a),
            };
            let admission =
                admission_for(&self.heights, vote.height, *vote.digest, voter, eligible);
            if !matches!(
                admission,
                Admission::ExistingCandidate | Admission::AdmitNew { .. }
            ) {
                continue;
            }
            let entry = self.heights.entry(vote.height).or_default();
            let candidate = entry.candidates.entry(*vote.digest).or_default();
            let before = entry.selected.is_some() || supported(candidate);
            let signatures = self
                .signatures
                .entry((vote.height, *vote.digest))
                .or_default();
            match voter {
                Voter::Key32(k) => {
                    candidate.keys32.insert(k);
                    signatures.by_key.insert(k, *vote.signature);
                }
                Voter::Key20(a) => {
                    candidate.keys20.insert(a);
                    signatures.by_address.insert(a, *vote.signature);
                }
            }
            if !before && supported(candidate) {
                entry.selected = Some(*vote.digest);
                selected = true;
            }
        }

        // 0x27605d0 and 0x27604d0 take the cutoff from this transition,
        // even when the tracker already has a greater watermark.
        if selected {
            self.watermark = self.watermark.max(vote.height);
            self.selected_at.insert(vote.height, now);
            if boundary {
                self.boundary = Boundary {
                    sealed: true,
                    digest: None,
                };
            }
            let cutoff = vote.height.saturating_sub(50_000);
            self.heights = self.heights.split_off(&cutoff);
            self.signatures = self.signatures.split_off(&(cutoff, [0; 32]));
        }
        Ok(selected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use node115_staking::{EpochSnapshot, SnapshotStore, ValidatorEntry};

    const FIRST: Address = [1; 20];
    const SECOND: Address = [2; 20];

    fn context(a: u64, b: u64) -> HandlerContext {
        let mut snapshots = SnapshotStore::new(9);
        snapshots.insert_snapshot(EpochSnapshot {
            epoch: 9,
            entries: vec![
                ValidatorEntry {
                    key: [1; 32],
                    signer: FIRST,
                    hot_address: SECOND,
                    stake: a,
                },
                ValidatorEntry {
                    key: [2; 32],
                    signer: SECOND,
                    hot_address: FIRST,
                    stake: b,
                },
            ],
        });
        HandlerContext {
            mode_b9a: 3,
            now: Moment::new(719163, 0, 0),
            snapshots,
            validators: [FIRST].into(),
            validator_signers: BTreeMap::from([(FIRST, FIRST)]),
            ..Default::default()
        }
    }

    fn vote(height: u64) -> DigestVote<'static> {
        DigestVote {
            height,
            digest: &[7; 32],
            signature: &[3; 65],
        }
    }

    #[test]
    fn active_weight_changes_do_not_retroactively_select_a_candidate() {
        let mut t = Tracker::default();
        let v = vote(1);
        assert_eq!(t.record(v, FIRST, &context(2, 1), None), Ok(false));
        assert_eq!(t.record(v, FIRST, &context(3, 1), None), Ok(false)); // already true on entry
        assert_eq!(t.record(v, SECOND, &context(u64::MAX, 1), None), Ok(false));
        assert_eq!(t.heights()[&1].selected, None);
        assert!(t.selected_at.is_empty());
        assert_eq!(t.record(vote(2), FIRST, &context(2, 1), None), Ok(false));
        assert_eq!(t.record(vote(2), SECOND, &context(2, 1), None), Ok(true));
        assert_eq!(t.heights()[&2].selected, Some([7; 32]));
    }

    #[test]
    fn address_at_capacity_can_join_the_candidate_just_created_by_the_epoch_key() {
        let mut t = Tracker {
            fraction: 0.5,
            ..Default::default()
        };
        let mut c = context(3, 1);
        let active = std::mem::take(&mut c.snapshots);
        // No 32-byte voter, so only the per-address count grows.
        for h in 0..2200 {
            assert_eq!(t.record(vote(h), FIRST, &c, None), Ok(false));
        }
        assert_eq!(t.heights.len(), 2200);
        assert_eq!(t.record(vote(2200), FIRST, &c, None), Ok(false));
        assert!(!t.heights.contains_key(&2200));
        c.snapshots = active;
        assert_eq!(t.record(vote(2200), FIRST, &c, None), Ok(true));
        let sig = t.signatures(2200, [7; 32]).unwrap();
        assert_eq!(sig.by_address[&FIRST], sig.by_key[&[1; 32]]);
        // At 2,200 pending entries, an existing candidate bypasses the cap.
        assert_eq!(t.record(vote(2199), FIRST, &c, None), Ok(true));
        c.snapshots = SnapshotStore::default();
        // Excluding the selected digests leaves 2,199 pending candidates.
        assert_eq!(t.record(vote(2201), FIRST, &c, None), Ok(false));
        assert!(t.signatures(2201, [7; 32]).is_some());
        assert_eq!(t.record(vote(2202), FIRST, &c, None), Ok(false));
        assert!(t.signatures(2202, [7; 32]).is_none());
    }

    /// Vectors from RE-009-i3923-hash-signature-record-inline-115. After a selection,
    /// 0x5afa7f0/0x5afadd0 (inline) and 0x27605d0/0x27604d0 (outlined) keep the unsigned
    /// maximum at +0x80, write word 1 at +0x90 (sealed, digest None) only when the
    /// selected height equals context +0x10, and prune below height.saturating_sub(50_000).
    #[test]
    fn selection_step_matches_115_record_bodies() {
        let mut t = Tracker {
            watermark: 0x8000_0000_0000_0005,
            ..Default::default()
        };
        let mut c = context(2, 1);
        assert_eq!(t.record(vote(0), FIRST, &c, None), Ok(false));
        assert_eq!(t.record(vote(1), FIRST, &c, None), Ok(false));
        c.current_height = 50_001;
        t.boundary.digest = Some([9; 32]);
        assert_eq!(t.record(vote(50_001), FIRST, &c, None), Ok(false));
        assert_eq!(t.record(vote(50_001), SECOND, &c, None), Ok(true));
        assert_eq!(t.watermark, 0x8000_0000_0000_0005);
        assert_eq!(
            t.boundary,
            Boundary {
                sealed: true,
                digest: None
            }
        );
        assert!(!t.heights().contains_key(&0));
        assert!(t.heights().contains_key(&1));

        // Height 7 saturates the cutoff to 0, and a boundary equal to the
        // running maximum (not the selected height) leaves the marker clear.
        let mut t = Tracker {
            watermark: 100,
            ..Default::default()
        };
        c.current_height = 100;
        assert_eq!(t.record(vote(0), FIRST, &c, None), Ok(false));
        assert_eq!(t.record(vote(7), FIRST, &c, None), Ok(false));
        assert_eq!(t.record(vote(7), SECOND, &c, None), Ok(true));
        assert_eq!(t.watermark, 100);
        assert!(!t.boundary.sealed);
        assert!(t.heights().contains_key(&0));
    }

    /// Vectors from RE-009-i3923-hash-signature-prune-115. The four prune bodies
    /// (0x5376540, 0x5376f80, 0x28ac490, 0x28aced0) keep every height at or above
    /// the cutoff, drop every lower height whether or not it was selected (its
    /// candidates and signer rows go with it) and write nothing outside the
    /// +0x18 height map, so the +0x60 schedule keeps the pruned height.
    #[test]
    fn prune_matches_115_prune_bodies() {
        let mut t = Tracker::default();
        let c = context(2, 1);
        assert_eq!(t.record(vote(0), FIRST, &c, None), Ok(false));
        assert_eq!(t.record(vote(2), FIRST, &c, None), Ok(false));
        assert_eq!(t.record(vote(1), FIRST, &c, None), Ok(false));
        assert_eq!(t.record(vote(1), SECOND, &c, None), Ok(true));
        assert_eq!(t.heights()[&1].selected, Some([7; 32]));
        assert_eq!(t.record(vote(50_002), FIRST, &c, None), Ok(false));
        assert_eq!(t.record(vote(50_002), SECOND, &c, None), Ok(true));
        // Cutoff 2: heights 0 (pending) and 1 (selected) go, 2 stays.
        assert_eq!(
            t.heights().keys().copied().collect::<Vec<_>>(),
            [2, 50_002]
        );
        assert!(t.signatures(1, [7; 32]).is_none());
        assert!(t.signatures(2, [7; 32]).is_some());
        assert_eq!(
            t.selected_at.keys().copied().collect::<Vec<_>>(),
            [1, 50_002]
        );
    }

    /// Observed in RE-009-i3923-vote-insert-emulation-115: 0x28aeac0 / 0x28b2f10 store a
    /// repeated vote over the previous signature in both families, also after the height is
    /// selected, and skip a different digest at a selected height without storing anything.
    #[test]
    fn repeated_vote_replaces_signatures_like_the_115_insert_body() {
        let signed = |digest: &'static [u8; 32], signature: &'static [u8; 65]| DigestVote {
            height: 7,
            digest,
            signature,
        };
        let mut t = Tracker::default();
        let c = context(2, 1);
        for (signature, tag) in [(&[3; 65], 3), (&[4; 65], 4)] {
            assert_eq!(
                t.record(signed(&[7; 32], signature), FIRST, &c, None),
                Ok(false)
            );
            let stored = t.signatures(7, [7; 32]).unwrap();
            assert_eq!(stored.by_key, BTreeMap::from([([1; 32], [tag; 65])]));
            assert_eq!(stored.by_address, BTreeMap::from([(FIRST, [tag; 65])]));
        }
        assert_eq!(
            t.record(signed(&[7; 32], &[5; 65]), SECOND, &c, None),
            Ok(true)
        );
        assert_eq!(
            t.record(signed(&[7; 32], &[6; 65]), FIRST, &c, None),
            Ok(false)
        );
        let stored = t.signatures(7, [7; 32]).unwrap();
        assert_eq!(
            stored.by_key,
            BTreeMap::from([([1; 32], [6; 65]), ([2; 32], [5; 65])])
        );
        assert_eq!(stored.by_address, BTreeMap::from([(FIRST, [6; 65])]));
        assert_eq!(
            t.record(signed(&[8; 32], &[6; 65]), FIRST, &c, None),
            Ok(false)
        );
        assert!(t.signatures(7, [8; 32]).is_none());
        assert_eq!(t.heights()[&7].candidates.len(), 1);
    }
}
