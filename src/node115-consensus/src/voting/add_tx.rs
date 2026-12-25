//! Transaction admission `add_tx` `0x2e1a120..0x2e1b59f` (5,247 B; its channel send names
//! node/src/consensus/mempool.rs:338:32), as trace I of
//! `research/work-items/RE-008-node115-consensus-multistep-trace` executes it on node #115 bytes
//! (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
//!
//! Order in the target:
//! 1. `0x2e1a14f..0x2e1a216`: the hash is Keccak-256 (rate 0x88, delimiter 1) of the
//!    transaction bytes (`0x5cda910`, `0x5cdad40`).
//! 2. A hash in the first batch map (`state+0x280`) is `AddTxDuplicate` (ConsensusError 35,
//!    `0x2e1a44e`); one among the committed hashes (`state+0xd8`) is `AddTxCommitted` (36,
//!    `0x2e1a483`). The second batch map (`state+0x2a0`) is not consulted.
//! 3. `0x2e215f0`: more than 5,000,000 bytes is `TxTooLarge` (43, `0x2e21610`); a decoding
//!    failure (`0x36abb10`, result word other than 0x1a2) is `AddTxNotSignedAction` (37). The
//!    batch value gets the weight: the saturating sum of `0x36c5a80` over the actions.
//! 4. A (broadcaster, nonce) already committed (`state+0x128`) is
//!    `AddTxDuplicateBroadcasterNonce` (39) naming the committed hash; then the broadcaster check
//!    `0x57bbfd0` refuses with `TxUnexpectedBroadcaster` (38).
//! 5. Accepted: the batch is stored in the first map with the clock (`state+0xb9c`) as its arrival
//!    and the hash and transaction are sent on the channel at `state+0x340` (message tag 1).
//! 6. Every exit, accepted or not, runs the commit `0x2e157c0` (`0x2e1ab9e`), which runs the vote.
//!
//! The error is only written to the event log (records "add_tx" "ok"/"err") and dropped;
//! `add_tx` returns nothing. Not modeled: the record itself, the first map's representation
//! changes (`0x234cae0` below 32 entries of the tree form, `0x23b39d0` above 63 of the ring form;
//! `RE-001-node115-mempool-registry-hysteresis`), and the
//! weights of action kinds whose adjusted kind is 24, 52 or 68.

use super::commit_step::CommitReport;
use super::{BatchMeta, HotStuffVoteState, VoteMembership};
use crate::block_rules::BlockProposerProvider;
use crate::round_progression::{Address, PackedDateTime, RoundState};

/// `0x2e21610`: `cmp $0x4c4b40; jbe` on the transaction's length.
pub const MAX_TX_BYTES: u64 = 5_000_000;

/// The kind of action the broadcaster check's fast path accepts (`cmpl $0xdc, 0x10(%rdx)`).
pub const FAST_PATH_ACTION_KIND: u32 = 0xdc;

/// One decoded action as the transaction path reads it (a 0x168-byte element): its kind (qword
/// +0x10), the length of its list (+0x28, read by the weight for adjusted kinds 2, 3, 4 and 14)
/// and the qword at +0x38 the fast path compares.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TxAction {
    pub kind: u64,
    /// Byte at action +0x18, read only for kind 0xc2 on the second-set path.
    pub subtype: u8,
    pub list_len: u64,
    pub word_38: u64,
}

/// What the decoder `0x36abb10` yields for an accepted transaction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedTx {
    pub nonce: u64,
    pub broadcaster: Address,
    pub actions: Vec<TxAction>,
}

/// `0x36c5a80`: kind - 0x86 (0x14 below 0x86) selects the arm. Adjusted kinds 2, 3, 4 and 14
/// weigh max(list length, 1); every other kind of the 92-entry table weighs 1.
///
/// # Panics
///
/// For adjusted kinds 24, 52 and 68 (not reconstructed) and kinds past the table.
pub fn action_weight(action: &TxAction) -> u64 {
    let adjusted = action.kind.checked_sub(0x86).unwrap_or(0x14);
    match adjusted {
        2 | 3 | 4 | 14 => action.list_len.max(1),
        24 | 52 | 68 => panic!("weight of action kind {:#x} is not reconstructed", action.kind),
        0..=91 => 1,
        _ => panic!("action kind {:#x} is past the weight table", action.kind),
    }
}

/// The fast path's view of the actions: `Some(word)` when there is at least one action and every
/// action has kind 0xdc (dword) and the same qword +0x38 `word`.
pub fn fast_path_word(actions: &[TxAction]) -> Option<u64> {
    let first = actions.first()?.word_38;
    actions
        .iter()
        .all(|a| a.kind as u32 == FAST_PATH_ACTION_KIND && a.word_38 == first)
        .then_some(first)
}

/// Action filter at 0x57bc1a6..0x57bc203. The pair comparison uses
/// the low dword after adjustment, the subtype arm the full qword.
pub fn secondary_eligible(actions: &[TxAction]) -> bool {
    !actions.is_empty()
        && actions.iter().all(|action| {
            let tag = action.kind.checked_sub(0x86).unwrap_or(0x14);
            (tag as u32).wrapping_sub(0x56) < 2 || (tag == 0x3c && action.subtype == 2)
        })
}

/// Keccak-256 as `0x2e1a14f..0x2e1a216` computes it (rate 136, delimiter 0x01), over the
/// permutation of the `node115-sponge-permutation` crate.
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut lanes = [0u64; 25];
    let mut block = [0u8; RATE];
    let mut chunks = data.chunks_exact(RATE);
    let absorb = |lanes: &mut [u64; 25], block: &[u8]| {
        for (lane, bytes) in lanes.iter_mut().zip(block.chunks_exact(8)) {
            *lane ^= u64::from_le_bytes(bytes.try_into().unwrap());
        }
        node115_sponge_permutation::permute(lanes);
    };
    for chunk in &mut chunks {
        absorb(&mut lanes, chunk);
    }
    let rest = chunks.remainder();
    block[..rest.len()].copy_from_slice(rest);
    block[rest.len()] ^= 0x01;
    block[RATE - 1] ^= 0x80;
    absorb(&mut lanes, &block);
    let mut out = [0u8; 32];
    for (bytes, lane) in out.chunks_exact_mut(8).zip(&lanes) {
        bytes.copy_from_slice(&lane.to_le_bytes());
    }
    out
}

/// The result `add_tx` logs and drops.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AddTxOutcome {
    Accepted { tx_hash: [u8; 32] },
    /// ConsensusError 35.
    Duplicate { tx_hash: [u8; 32] },
    /// ConsensusError 36.
    Committed { tx_hash: [u8; 32] },
    /// ConsensusError 43.
    TooLarge { tx_hash: [u8; 32], size: u64 },
    /// ConsensusError 37.
    NotSignedAction { tx_hash: [u8; 32] },
    /// ConsensusError 39; `existing` is the committed hash holding the (broadcaster, nonce).
    DuplicateBroadcasterNonce { tx_hash: [u8; 32], existing: [u8; 32] },
    /// ConsensusError 38.
    UnexpectedBroadcaster { tx_hash: [u8; 32], broadcaster: Address },
}

impl AddTxOutcome {
    /// The ConsensusError tag of a refusal (the 46-variant order of `0x5a2c270`).
    pub fn error_tag(&self) -> Option<u8> {
        Some(match self {
            AddTxOutcome::Accepted { .. } => return None,
            AddTxOutcome::Duplicate { .. } => 35,
            AddTxOutcome::Committed { .. } => 36,
            AddTxOutcome::NotSignedAction { .. } => 37,
            AddTxOutcome::UnexpectedBroadcaster { .. } => 38,
            AddTxOutcome::DuplicateBroadcasterNonce { .. } => 39,
            AddTxOutcome::TooLarge { .. } => 43,
        })
    }

    pub fn tx_hash(&self) -> [u8; 32] {
        match self {
            AddTxOutcome::Accepted { tx_hash }
            | AddTxOutcome::Duplicate { tx_hash }
            | AddTxOutcome::Committed { tx_hash }
            | AddTxOutcome::TooLarge { tx_hash, .. }
            | AddTxOutcome::NotSignedAction { tx_hash }
            | AddTxOutcome::DuplicateBroadcasterNonce { tx_hash, .. }
            | AddTxOutcome::UnexpectedBroadcaster { tx_hash, .. } => *tx_hash,
        }
    }

    /// Whether the decoder ran (every outcome after the size bound).
    pub fn decoded(&self) -> bool {
        !matches!(
            self,
            AddTxOutcome::Duplicate { .. } | AddTxOutcome::Committed { .. } | AddTxOutcome::TooLarge { .. }
        )
    }
}

/// `0x2e215f0`: the size bound, the decoder `0x36abb10` and the weight. No arrival time.
fn decode_batch(
    tx_hash: [u8; 32],
    bytes: &[u8],
    decode: impl FnOnce(&[u8]) -> Option<DecodedTx>,
) -> Result<BatchMeta, AddTxOutcome> {
    let size = bytes.len() as u64;
    if size > MAX_TX_BYTES {
        return Err(AddTxOutcome::TooLarge { tx_hash, size });
    }
    let tx = decode(bytes).ok_or(AddTxOutcome::NotSignedAction { tx_hash })?;
    Ok(BatchMeta {
        nonce: tx.nonce,
        broadcaster: tx.broadcaster,
        arrival: None,
        weight: tx
            .actions
            .iter()
            .fold(0u64, |sum, action| sum.saturating_add(action_weight(action))),
        fast_path: fast_path_word(&tx.actions),
        secondary_eligible: secondary_eligible(&tx.actions),
    })
}

/// One `add_tx`: its outcome and the commit (with its vote) that follows every exit.
#[derive(Clone, Debug)]
pub struct AddTxReport<PE> {
    pub outcome: AddTxOutcome,
    pub commit: CommitReport<PE>,
}

impl HotStuffVoteState {
    /// The broadcaster check `0x57bbfd0`: fast path, primary set, then restricted set.
    pub fn broadcaster_admitted(&self, meta: &BatchMeta) -> bool {
        if let (Some(config), Some(word)) = (self.broadcaster_fast_path, meta.fast_path) {
            if config == word {
                return true;
            }
        }
        self.allowed_broadcasters.contains(&meta.broadcaster)
            || (self.restricted_broadcasters.contains(&meta.broadcaster) && meta.secondary_eligible)
    }

    /// Reconstructs `0x2e1a120`. `decode` stands for the decoder `0x36abb10` (`None`: failure).
    pub fn add_tx<P: BlockProposerProvider>(
        &mut self,
        round_state: &mut RoundState,
        bytes: &[u8],
        decode: impl FnOnce(&[u8]) -> Option<DecodedTx>,
        active_validators: &impl VoteMembership,
        proposers: &P,
        now: PackedDateTime,
    ) -> AddTxReport<P::Error> {
        let outcome = self.admit_tx(round_state.clock, bytes, decode);
        let commit = self.commit_and_vote(round_state, active_validators, proposers, now);
        AddTxReport { outcome, commit }
    }

    /// A transaction that came with a block in a reply (`0x2e0d6b0..0x2e0dc05`): one that is in
    /// neither batch map nor committed goes to the second map under the row's own hash. Its
    /// broadcaster and nonce are not checked here. Returns whether it was stored and sent.
    pub(super) fn store_supplied_tx(
        &mut self,
        tx_hash: [u8; 32],
        bytes: &[u8],
        decode: impl FnOnce(&[u8]) -> Option<DecodedTx>,
    ) -> bool {
        if self.batch_size(&tx_hash).is_some() || self.excluded_batches.contains(&tx_hash) {
            return false;
        }
        let Ok(meta) = decode_batch(tx_hash, bytes, decode) else {
            return false;
        };
        self.fallback_tx_sizes.insert(tx_hash, bytes.len() as u64);
        self.batch_meta.insert(tx_hash, meta);
        true
    }

    pub(super) fn admit_tx(
        &mut self,
        clock: PackedDateTime,
        bytes: &[u8],
        decode: impl FnOnce(&[u8]) -> Option<DecodedTx>,
    ) -> AddTxOutcome {
        let tx_hash = keccak256(bytes);
        if self.local_tx_sizes.contains_key(&tx_hash) {
            return AddTxOutcome::Duplicate { tx_hash };
        }
        if self.excluded_batches.contains(&tx_hash) {
            return AddTxOutcome::Committed { tx_hash };
        }
        let size = bytes.len() as u64;
        let meta = match decode_batch(tx_hash, bytes, decode) {
            Ok(meta) => BatchMeta { arrival: Some(clock), ..meta },
            Err(refused) => return refused,
        };
        if let Some(existing) = self.committed_nonces.get(&(meta.broadcaster, meta.nonce)) {
            return AddTxOutcome::DuplicateBroadcasterNonce {
                tx_hash,
                existing: *existing,
            };
        }
        if !self.broadcaster_admitted(&meta) {
            return AddTxOutcome::UnexpectedBroadcaster {
                tx_hash,
                broadcaster: meta.broadcaster,
            };
        }
        self.local_tx_sizes.insert(tx_hash, size);
        self.batch_meta.insert(tx_hash, meta);
        AddTxOutcome::Accepted { tx_hash }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keccak256_known_vectors() {
        let hex = |d: [u8; 32]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(
            hex(keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
        assert_eq!(
            hex(keccak256(b"abc")),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        );
    }

    #[test]
    fn weights_and_fast_path() {
        let a = |kind, list_len, word_38| TxAction { kind, subtype: 0, list_len, word_38 };
        assert_eq!(action_weight(&a(0x88, 0, 0)), 1);
        assert_eq!(action_weight(&a(0x88, 7, 0)), 7);
        assert_eq!(action_weight(&a(0x86, 9, 0)), 1);
        assert_eq!(action_weight(&a(0x10, 9, 0)), 1); // adjusted 0x14
        assert_eq!(fast_path_word(&[]), None);
        assert_eq!(fast_path_word(&[a(0xdc, 0, 5), a(0xdc, 0, 5)]), Some(5));
        assert_eq!(fast_path_word(&[a(0xdc, 0, 5), a(0xdd, 0, 5)]), None);
        assert_eq!(fast_path_word(&[a(0xdc, 0, 5), a(0xdc, 0, 6)]), None);
    }
}
