//! Node #115 vote-round quorum scan `0x36879a0` (`[0x36879a0, 0x368851f)`), dispatcher case 0
//! of `0x54cae80` / `0x54ca6b0` / `0x2beecd0`
//! (research/work-items/RE-009-i3923-vote-round-quorum-scan-115).
//!
//! Observed by executing the target bytes: for every round of the map at object `+0x18` whose
//! value is still pending (byte `+0` non-zero), in key order, the scan tests the round's
//! candidates in digest order. The first candidate whose 32-byte signer set passes the shared
//! stake check `0x36c7f70` and whose 20-byte voter set passes the count gate (fraction at object
//! `+0x38`, total = the validator set's length word) decides the round: the scan writes the
//! word 0 at value `+0` and the digest at value `+8`, and pushes one `0xa0`-byte row
//! (round key, clones of both sets, digest). Rounds already decided are skipped; a round with
//! no passing candidate stays pending. What the rounds are is not identified.

use std::collections::{BTreeMap, BTreeSet};

use node115_digest_support_gate::supports;
use node115_digest_vote_admission::{Candidate, Digest, HeightEntry, Key20, Key32};

/// One pushed row of `0x36879a0` (`0xa0` bytes: key `+0`, signer set `+0x40`, voter set
/// `+0x60`, digest `+0x80`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoundDecision<K> {
    pub round: K,
    pub digest: Digest,
    pub keys32: BTreeSet<Key32>,
    pub keys20: BTreeSet<Key20>,
}

/// `0x36879a0(out, rounds, stake, &validators)`. `selected == None` is a pending round (value
/// byte `+0` non-zero); a decided round gets `Some(digest)`. The count gate's total is
/// `validators.len()` (the set's length word at `+0x10`), and a fraction equal to zero (either
/// sign) bypasses it (`0x3687f24`).
pub fn decide_pending_rounds<K: Ord + Clone>(
    rounds: &mut BTreeMap<K, HeightEntry<Candidate>>,
    weights: &BTreeMap<Key32, u64>,
    fraction: f64,
    validators: &BTreeSet<Key20>,
) -> Vec<RoundDecision<K>> {
    let total = validators.len() as u64;
    let mut out = Vec::new();
    for (key, entry) in rounds.iter_mut() {
        if entry.selected.is_some() {
            continue;
        }
        let winner = entry
            .candidates
            .iter()
            .find(|(_, c)| supports(weights, &c.keys32, fraction, validators, total, &c.keys20));
        if let Some((digest, c)) = winner {
            out.push(RoundDecision {
                round: key.clone(),
                digest: *digest,
                keys32: c.keys32.clone(),
                keys20: c.keys20.clone(),
            });
            entry.selected = Some(*digest);
        }
    }
    out
}
