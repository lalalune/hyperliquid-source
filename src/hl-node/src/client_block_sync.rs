//! Real node #115 `ClientBlocks` wire decoding and pre-execution Quorum
//! Certificate verification for `hl-node` sync.
//!
//! Target binary anchors (Linux x86-64 node #115,
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`):
//! - `0x5aac7c0` / `0x5824f20`: `GossipRpcResponse::ClientBlocks` wire decode
//!   (`node115-client-block-success::decode_payload_prefix_metered`)
//! - `0x5aaa810` -> `0x4fb65f0`: `ClientBlocks` success reply wire encode
//!   (`node115-replay-wire-encoder::encode_client_blocks`)
//! - `0x4de6470` / `0x4dbf950`: QC/TC voter-map normalization (stable sort on
//!   20-byte signer + adjacent-run last-row replacement; `<= 64` flat ring,
//!   `>= 65` tree)
//! - `0x4facd10` / `0x4fadcc0` / `0x4fae100`: retained `Client` batch &
//!   `CommitProof` verification (`node_runtime::peer_sync::verify_client_batch`
//!   + `node115-certificate-caller::decide`)
//! - `0x57e8970` / `0x2786870` / `0x59d6b80`: signed block admission, proposer
//!   schedule (`0x595cb30`), tx hash cap/dedup, parent QC/TC validation
//! - `0x595fd20` / `0x595f880` / `0x4e00160` / `0x595bc40` / `0x4d3e1a0` /
//!   `0x57e8bd0` / `0x57e8d40` / `0x1536a90`: nested QC decision, unique-signer
//!   collection, strict `3 * signed > 2 * total` stake + validator-fraction
//!   quorum, domain-separated Keccak-256 preimage, and secp256k1 recovery.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use bincode_fork::{ByteVec, Decode, DecoderImpl, SliceReader, standard};
use net_utils::ClientBlocksError;
use action_wire::user::{NamedAction, SignedAction as WireSignedAction, SignedBody};
use node_runtime::{
    error::NodeError,
    gossip_rpc::decode_client_blocks,
    peer_sync::{ClientBatchError, ConsensusHook, NvExecution, NvProposers, SignedActionBundle},
};
use node115_certificate_caller::{
    Block as SigningBlock, Decision, Parent as SigningParent, TimeoutRow, Timestamp, block_digest,
};
use node115_client_block_success::{
    self as wire, AdmittedTimestamp, Client, Parent, QuorumCertificate, admit_timestamp,
    decode_payload_prefix_metered, replay_parent_projection, replay_retained_parent_link,
};
use node115_consensus::{
    Certificate, CertificateDecisionOutput, CertificateVerdict, Context, ProposerError,
    StakeSetProvider, decide_nested,
    nested_certificate::{
        TAG_CONTINUE,
        sigmap::{SigMap, SigRow, Signature},
    },
    verification_primitives,
};
use node115_replay_wire_encoder::{ReplayEncodeError, encode_client_blocks};

use crate::engine::{EngineError, MAX_CHECKPOINT_BYTES, NodeBlock, format_hex_32};
use crate::gossip::{self, GossipBatchError};

/// Maximum buffered unconfirmed blocks permitted before a `CommitProof`
/// (`#115` `0x5a895f8`, matching `node_runtime::peer_sync::NvStream::receive`).
pub const MAX_UNCONFIRMED_CLIENTS: usize = 100;

/// Errors raised while decoding, verifying, or applying #115 `ClientBlocks`.
#[derive(Debug)]
pub enum ClientBlockSyncError {
    /// Wire decode error on the `#115` `GossipRpcResponse::ClientBlocks` frame.
    Decode(String),
    /// Unconsumed trailing bytes after a decoded `#115` wire payload.
    TrailingBytes { remaining: usize },
    /// Wire encode error from `node115-replay-wire-encoder`.
    Encode(ReplayEncodeError),
    /// Peer returned a well-formed `#115` `ClientBlocksError`.
    PeerError(ClientBlocksError),
    /// Empty batch cannot advance or certify chain state.
    EmptyBatch,
    /// More than `MAX_UNCONFIRMED_CLIENTS` consecutive blocks lacked a `CommitProof`.
    TooManyUnconfirmed { count: usize },
    /// Stream ended with unconfirmed blocks that had no closing `CommitProof`.
    MissingCommitProof,
    /// First block in a batch/stream did not link to the node's last verified digest.
    ParentDigestMismatch {
        expected: [u8; 32],
        found: [u8; 32],
    },
    /// Batch failed `#115` pre-execution consensus / QC / signature / attachment checks.
    BatchVerification(GossipBatchError<ProposerError>),
    /// `CommitProof` committed round (`fields[4]`) lies beyond the ready `#115`
    /// `0x5a81650` stake-history window (`max(base + 2000, execution + 201)`).
    CommitProofStakeHistoryUnavailable {
        committed_round: u64,
        final_until: u64,
    },
    /// Standalone QC verification (`0x595fd20`) rejected the certificate.
    QcRejected(CertificateDecisionOutput<CertificateVerdict>),
    /// Expected a single `#115` `Client` wire record, found another count.
    UnexpectedClientCount { expected: usize, found: usize },
    /// Block timestamp failed canonical `#115` calendar conversion.
    InvalidTimestamp,
    /// Block height or round arithmetic overflowed `u64`.
    RoundOverflow,
    /// Engine execution or checkpoint error after verification.
    Engine(EngineError),
}

impl fmt::Display for ClientBlockSyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode(msg) => write!(f, "node115 ClientBlocks decode failed: {msg}"),
            Self::TrailingBytes { remaining } => {
                write!(f, "node115 ClientBlocks payload has {remaining} trailing bytes")
            }
            Self::Encode(err) => write!(f, "node115 ClientBlocks encode failed: {err:?}"),
            Self::PeerError(err) => write!(f, "peer refused ClientBlocks request: {err}"),
            Self::EmptyBatch => write!(f, "empty ClientBlocks batch"),
            Self::TooManyUnconfirmed { count } => {
                write!(f, "too many unconfirmed client blocks before CommitProof: {count}")
            }
            Self::MissingCommitProof => {
                write!(f, "unconfirmed client blocks missing closing CommitProof")
            }
            Self::ParentDigestMismatch { expected, found } => write!(
                f,
                "parent block digest mismatch: expected {}, got {}",
                format_hex_32(expected),
                format_hex_32(found),
            ),
            Self::BatchVerification(err) => {
                write!(f, "pre-execution QC/batch verification failed: {err:?}")
            }
            Self::CommitProofStakeHistoryUnavailable {
                committed_round,
                final_until,
            } => write!(
                f,
                "CommitProof committed round {committed_round} is outside ready stake history window (< {final_until})"
            ),
            Self::QcRejected(out) => {
                write!(f, "quorum certificate rejected (tag={:?}): {out:?}", out.tag())
            }
            Self::UnexpectedClientCount { expected, found } => {
                write!(f, "expected {expected} client block(s), decoded {found}")
            }
            Self::InvalidTimestamp => write!(f, "invalid node115 admitted timestamp"),
            Self::RoundOverflow => write!(f, "block height/round overflow"),
            Self::Engine(err) => write!(f, "engine execution failed: {err}"),
        }
    }
}

impl std::error::Error for ClientBlockSyncError {}

impl From<EngineError> for ClientBlockSyncError {
    fn from(err: EngineError) -> Self {
        Self::Engine(err)
    }
}

/// Summary of one commit-proof-terminated `#115` `Client` batch verified before execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedClientBatch {
    pub count: usize,
    pub start_round: u64,
    pub end_round: u64,
    pub last_block_digest: [u8; 32],
    pub commit_child_digest: [u8; 32],
    pub commit_child_parent_cert_round: u64,
}

/// Summary returned after verifying and executing `#115` `Client` blocks in `NodeEngine`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedBatchSummary {
    pub blocks_applied: usize,
    pub start_round: u64,
    pub end_round: u64,
    pub committed_round: u64,
    pub last_block_digest: [u8; 32],
    pub abci_state_root: [u8; 32],
}

/// Convert a `#115` wire `Signature` (8 little-endian `u64` limbs + recovery byte)
/// into the 65-byte consensus signature layout expected by `0x1536a90`.
pub fn wire_sig_to_consensus(value: &wire::Signature) -> Signature {
    let mut bytes = [0u8; 65];
    for (chunk, word) in bytes[..64].chunks_exact_mut(8).zip(value.limbs) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    bytes[64] = value.recovery;
    bytes
}

/// Convert a 65-byte consensus signature into the `#115` wire `Signature` layout.
pub fn consensus_sig_to_wire(bytes: &Signature) -> wire::Signature {
    let mut limbs = [0u64; 8];
    for (limb, chunk) in limbs.iter_mut().zip(bytes[..64].chunks_exact(8)) {
        *limb = u64::from_le_bytes(chunk.try_into().expect("8-byte limb chunk"));
    }
    wire::Signature {
        limbs,
        recovery: bytes[64],
    }
}

/// Normalize a wire `QuorumCertificate` into a consensus `Certificate` using
/// `#115` `0x4de6470` rules (sorted by 20-byte signer, last row per signer kept,
/// flat ring up to 64 unique signers and tree above 64).
pub fn wire_qc_to_certificate(value: &QuorumCertificate) -> Certificate {
    let [version, round, f30, f38, f40] = value.fields;
    let votes: BTreeMap<[u8; 20], Signature> = value
        .votes
        .iter()
        .map(|vote| (vote.signer, wire_sig_to_consensus(&vote.signature)))
        .collect();
    let len = votes.len();
    let sigs = if len <= 64 {
        SigMap::Ring {
            rows: votes
                .into_iter()
                .map(|(key, sig)| SigRow { key, sig })
                .collect(),
            head: 0,
            len,
        }
    } else {
        SigMap::Tree(votes)
    };
    Certificate {
        sigs,
        pair: [version, round],
        f30,
        f38,
        f40,
        hash: value.hash,
    }
}

/// Project a decoded `#115` wire `Header` into `node115_certificate_caller::Block`
/// for exact variant-0 domain-separated Keccak-256 digesting (`0x57e8d40`).
pub fn wire_header_to_block(header: &wire::Header) -> SigningBlock {
    let time = header.timestamp;
    let packed = u64::from(time.packed_date) | (u64::from(time.second_of_day) << 32);
    let parent = match &header.parent {
        Parent::QuorumCertificate(qc) => SigningParent::Simple(wire_qc_to_certificate(qc)),
        Parent::Timeout {
            certificate,
            quorum_certificate,
        } => {
            let votes: BTreeMap<[u8; 20], &wire::TimeoutVote> = certificate
                .votes
                .iter()
                .map(|vote| (vote.signer, vote))
                .collect();
            SigningParent::Composite {
                primary: wire_qc_to_certificate(&certificate.quorum_certificate),
                round: certificate.field,
                timeout_rows: votes
                    .into_iter()
                    .map(|(key, vote)| TimeoutRow {
                        key,
                        value: vote.field,
                        signature: wire_sig_to_consensus(&vote.signature),
                    })
                    .collect(),
                optional: quorum_certificate.as_ref().map(wire_qc_to_certificate),
            }
        }
    };
    SigningBlock {
        address: header.address,
        hashes: header.hashes.clone(),
        timestamp: Timestamp::from_packed_calendar(packed, time.nanoseconds),
        parent,
    }
}

/// Compute the `#115` domain-separated variant-0 Keccak-256 digest of a decoded header.
pub fn client_block_digest(header: &wire::Header) -> [u8; 32] {
    block_digest(&wire_header_to_block(header))
}

/// Parent round linked by a `#115` block (`0x4fadcc0`).
pub fn client_parent_round(parent: &Parent) -> u64 {
    replay_retained_parent_link(parent).identity
}

/// Parent block digest linked by a `#115` block (`0x4fadcc0`).
pub fn client_parent_hash(parent: &Parent) -> [u8; 32] {
    replay_retained_parent_link(parent).predecessor
}

/// Consensus round of a `#115` block (`parent_cert_round.saturating_add(1)`).
pub fn client_block_round(parent: &Parent) -> u64 {
    replay_parent_projection(parent).successor
}

/// Round carried by the block's parent certificate (`qc.fields[2]` for QC,
/// `tc.field` for TC), such that `client_parent_cert_round(p).saturating_add(1) == client_block_round(p)`.
pub fn client_parent_cert_round(parent: &Parent) -> u64 {
    match parent {
        Parent::QuorumCertificate(qc) => qc.fields[2],
        Parent::Timeout { certificate, .. } => certificate.field,
    }
}

/// Convert a `#115` `AdmittedTimestamp` to signed Unix seconds, re-verifying
/// the packed calendar fields through `node115_client_block_success::admit_timestamp`.
pub fn client_timestamp_unix_seconds(
    value: AdmittedTimestamp,
) -> Result<i64, ClientBlockSyncError> {
    let year = i64::from((value.packed_date as i32) >> 13);
    let ordinal = i64::from((value.packed_date >> 4) & 0x1ff);
    let previous_year = year - 1;
    let days = 365 * previous_year + previous_year.div_euclid(4) - previous_year.div_euclid(100)
        + previous_year.div_euclid(400)
        + ordinal
        - 719_163;
    let seconds = days
        .checked_mul(86_400)
        .and_then(|s| s.checked_add(i64::from(value.second_of_day)))
        .ok_or(ClientBlockSyncError::InvalidTimestamp)?;
    if admit_timestamp(seconds, value.nanoseconds) != Ok(value) {
        return Err(ClientBlockSyncError::InvalidTimestamp);
    }
    Ok(seconds)
}

/// Convert a `#115` `AdmittedTimestamp` at or after the Unix epoch to Unix milliseconds.
pub fn client_timestamp_millis(value: AdmittedTimestamp) -> Result<u64, ClientBlockSyncError> {
    let seconds = client_timestamp_unix_seconds(value)?;
    let secs_u64 = u64::try_from(seconds).map_err(|_| ClientBlockSyncError::InvalidTimestamp)?;
    secs_u64
        .checked_mul(1_000)
        .and_then(|ms| ms.checked_add(u64::from(value.nanoseconds / 1_000_000)))
        .ok_or(ClientBlockSyncError::InvalidTimestamp)
}

// #115 `0x4de6470` (QC) and `0x4dbf950` (TC): stable sort on 20-byte signer
// and adjacent-run last-row replacement.
fn normalize_votes<T>(rows: &mut Vec<T>, signer: impl Fn(&T) -> [u8; 20]) {
    rows.sort_by_key(&signer);
    rows.dedup_by(|later, kept| {
        if signer(later) != signer(kept) {
            return false;
        }
        std::mem::swap(kept, later);
        true
    });
}

fn normalize_quorum(qc: &mut QuorumCertificate) {
    normalize_votes(&mut qc.votes, |row| row.signer);
}

fn normalize_parent(parent: &mut Parent) {
    match parent {
        Parent::QuorumCertificate(qc) => normalize_quorum(qc),
        Parent::Timeout {
            certificate,
            quorum_certificate,
        } => {
            normalize_quorum(&mut certificate.quorum_certificate);
            normalize_votes(&mut certificate.votes, |row| row.signer);
            if let Some(qc) = quorum_certificate {
                normalize_quorum(qc);
            }
        }
    }
}

pub(crate) fn normalize_clients(clients: &mut [Client]) {
    for client in clients {
        normalize_parent(&mut client.block.header.parent);
        if let Some(proof) = &mut client.block.commit_proof {
            normalize_parent(&mut proof.header.parent);
            normalize_quorum(&mut proof.quorum_certificate);
        }
    }
}

/// Encode `#115` `Client` records into the exact `GossipRpcResponse::ClientBlocks(Ok(...))`
/// wire payload (`0x5aaa810` -> `0x4fb65f0`).
pub fn encode_client_blocks_reply(clients: &[&Client]) -> Result<Vec<u8>, ClientBlockSyncError> {
    encode_client_blocks(clients).map_err(ClientBlockSyncError::Encode)
}

/// Decode a `#115` `GossipRpcResponse::ClientBlocks` wire payload using the
/// native prefix decoder (`0x5aac7c0` / `0x5824f20`) and voter-map normalization
/// (`0x4de6470` / `0x4dbf950`).
pub fn decode_client_blocks_reply(
    body: &[u8],
    limit: u64,
) -> Result<Result<Vec<Client>, ClientBlocksError>, ClientBlockSyncError> {
    decode_client_blocks(body, limit).map_err(|err| ClientBlockSyncError::Decode(err.to_string()))
}

/// Strictly decode a `#115` `GossipRpcResponse::ClientBlocks` wire payload
/// (`0x5aac7c0` -> `0x5824f20` metered `node115-client-block-success` +
/// `0x4de6470`/`0x4dbf950` voter normalization), rejecting any unconsumed
/// trailing bytes.
pub fn decode_client_blocks_reply_exact(
    body: &[u8],
    limit: u64,
) -> Result<Result<Vec<Client>, ClientBlocksError>, ClientBlockSyncError> {
    let config = standard().with_limit_bytes(limit);
    let mut decoder = DecoderImpl::new(SliceReader::new(body), config);
    let outer = decoder
        .read_u32()
        .map_err(|e| ClientBlockSyncError::Decode(e.to_string()))?;
    if outer != 0 {
        return Err(ClientBlockSyncError::Decode(format!(
            "expected GossipRpcResponse::ClientBlocks tag 0, found {outer}"
        )));
    }
    match decoder
        .read_u32()
        .map_err(|e| ClientBlockSyncError::Decode(e.to_string()))?
    {
        0 => {
            let outcome = decode_payload_prefix_metered(
                decoder.reader().remaining(),
                Some(limit),
                decoder.bytes_read(),
            );
            let mut clients = outcome
                .result
                .map_err(|e| ClientBlockSyncError::Decode(format!("{e:?}")))?;
            if !outcome.remaining.is_empty() {
                return Err(ClientBlockSyncError::TrailingBytes {
                    remaining: outcome.remaining.len(),
                });
            }
            normalize_clients(&mut clients);
            Ok(Ok(clients))
        }
        1 => {
            let err = ClientBlocksError::decode(&mut decoder)
                .map_err(|e| ClientBlockSyncError::Decode(e.to_string()))?;
            let remaining = decoder.reader().remaining().len();
            if remaining != 0 {
                return Err(ClientBlockSyncError::TrailingBytes { remaining });
            }
            Ok(Err(err))
        }
        found => Err(ClientBlockSyncError::Decode(format!(
            "unexpected Result<Vec<Client>, ClientBlocksError> discriminant {found}"
        ))),
    }
}

/// Encode a single `#115` `Client` as a 1-element `ClientBlocks` wire payload
/// (`[0, 0, 1, block, attachments]`).
pub fn encode_single_client_wire(client: &Client) -> Result<Vec<u8>, ClientBlockSyncError> {
    encode_client_blocks_reply(&[client])
}

/// Strictly decode a single `#115` `Client` wire payload (`[0, 0, 1, block, attachments]`),
/// rejecting errors, trailing bytes, or any count other than 1.
pub fn decode_single_client_wire(
    bytes: &[u8],
    limit: u64,
) -> Result<Client, ClientBlockSyncError> {
    let clients = match decode_client_blocks_reply_exact(bytes, limit)? {
        Ok(clients) => clients,
        Err(peer_err) => return Err(ClientBlockSyncError::PeerError(peer_err)),
    };
    if clients.len() != 1 {
        return Err(ClientBlockSyncError::UnexpectedClientCount {
            expected: 1,
            found: clients.len(),
        });
    }
    Ok(clients.into_iter().next().expect("length checked == 1"))
}

/// Verify a single `#115` wire `QuorumCertificate` through `0x4de6470`
/// normalization and `0x595fd20` (`decide_nested`) using real secp256k1
/// recovery (`0x1536a90`).
pub fn verify_wire_qc(
    qc: &QuorumCertificate,
    ctx: &Context,
    stakes: &impl StakeSetProvider,
) -> Result<(), ClientBlockSyncError> {
    let cert = wire_qc_to_certificate(qc);
    let primitives = verification_primitives();
    let verdict = decide_nested(&cert, ctx, stakes, &primitives);
    if verdict.tag() == Some(TAG_CONTINUE) {
        Ok(())
    } else {
        Err(ClientBlockSyncError::QcRejected(verdict))
    }
}

/// Verify a single commit-proof-terminated batch of decoded `#115` `Client`
/// blocks against `consensus` BEFORE any execution.
pub fn verify_client_batch_with_link(
    clients: &[Client],
    expected_parent_round: u64,
    expected_parent_hash: Option<[u8; 32]>,
    consensus: &NvExecution<NvProposers>,
) -> Result<VerifiedClientBatch, ClientBlockSyncError> {
    let first = clients.first().ok_or(ClientBlockSyncError::EmptyBatch)?;
    if let Some(expected_hash) = expected_parent_hash {
        let found = client_parent_hash(&first.block.header.parent);
        if found != expected_hash {
            return Err(ClientBlockSyncError::ParentDigestMismatch {
                expected: expected_hash,
                found,
            });
        }
    }
    let last = clients.last().expect("non-empty batch");
    if let Some(proof) = &last.block.commit_proof {
        let committed_round = proof.quorum_certificate.fields[4];
        // `#115` `0x5a81650` (`node-runtime/src/peer_sync/nv.rs:124-148`):
        // never evaluate `StakeHistory::lookup` when `CommitProof`'s committed
        // round exceeds `expected_parent_round` or the ready stake-history window.
        if committed_round > expected_parent_round {
            return Err(ClientBlockSyncError::BatchVerification(
                ClientBatchError::CommitProof(Decision::BlockDigestMismatch),
            ));
        }
        let final_until = consensus
            .history
            .base
            .saturating_add(2000)
            .max(consensus.history.execution.saturating_add(201));
        if committed_round >= final_until {
            return Err(ClientBlockSyncError::CommitProofStakeHistoryUnavailable {
                committed_round,
                final_until,
            });
        }
    }
    gossip::verify_execution(clients, expected_parent_round, consensus)
        .map_err(ClientBlockSyncError::BatchVerification)?;

    let proof = last
        .block
        .commit_proof
        .as_ref()
        .ok_or(ClientBlockSyncError::MissingCommitProof)?;
    Ok(VerifiedClientBatch {
        count: clients.len(),
        start_round: client_block_round(&first.block.header.parent),
        end_round: client_block_round(&last.block.header.parent),
        last_block_digest: client_block_digest(&last.block.header),
        commit_child_digest: client_block_digest(&proof.header),
        commit_child_parent_cert_round: client_parent_cert_round(&proof.header.parent),
    })
}

/// Decode a `#115` `ClientBlocks` wire reply and verify it as a single
/// commit-proof-terminated batch BEFORE any execution.
pub fn verify_client_blocks_wire(
    body: &[u8],
    limit: u64,
    expected_parent_round: u64,
    expected_parent_hash: Option<[u8; 32]>,
    consensus: &NvExecution<NvProposers>,
) -> Result<(Vec<Client>, VerifiedClientBatch), ClientBlockSyncError> {
    let clients = match decode_client_blocks_reply_exact(body, limit)? {
        Ok(clients) => clients,
        Err(peer_err) => return Err(ClientBlockSyncError::PeerError(peer_err)),
    };
    let summary = verify_client_batch_with_link(
        &clients,
        expected_parent_round,
        expected_parent_hash,
        consensus,
    )?;
    Ok((clients, summary))
}

/// Verify a stream of decoded `#115` `Client` blocks that may contain one or
/// more `CommitProof` boundaries (matching `#115` `NvStream::receive`
/// `0x5a897e0` + `0x4facd10`).
///
/// Every commit-terminated partition is verified in full — including cross-batch
/// parent digest continuity — BEFORE returning `Ok`. Any unconfirmed trailing
/// blocks or `> MAX_UNCONFIRMED_CLIENTS` unconfirmed blocks fail closed.
pub fn verify_client_stream(
    clients: &[Client],
    expected_parent_round: u64,
    expected_parent_hash: Option<[u8; 32]>,
    consensus: &NvExecution<NvProposers>,
) -> Result<Vec<VerifiedClientBatch>, ClientBlockSyncError> {
    if clients.is_empty() {
        return Err(ClientBlockSyncError::EmptyBatch);
    }
    let mut batches = Vec::new();
    let mut start_idx = 0usize;
    let mut next_parent_round = expected_parent_round;
    let mut next_parent_hash = expected_parent_hash;

    for (idx, client) in clients.iter().enumerate() {
        if client.block.commit_proof.is_none() {
            let buffered = idx - start_idx;
            if buffered >= MAX_UNCONFIRMED_CLIENTS {
                return Err(ClientBlockSyncError::TooManyUnconfirmed {
                    count: buffered + 1,
                });
            }
            continue;
        }
        let slice = &clients[start_idx..=idx];
        let verified = verify_client_batch_with_link(
            slice,
            next_parent_round,
            next_parent_hash,
            consensus,
        )?;
        next_parent_round = verified.end_round;
        next_parent_hash = Some(verified.last_block_digest);
        batches.push(verified);
        start_idx = idx + 1;
    }

    if start_idx != clients.len() {
        return Err(ClientBlockSyncError::MissingCommitProof);
    }
    Ok(batches)
}

/// Strictly decode a `#115` `ClientBlocks` wire reply and verify every
/// commit-terminated partition in the stream BEFORE any execution.
pub fn verify_client_stream_wire(
    body: &[u8],
    limit: u64,
    expected_parent_round: u64,
    expected_parent_hash: Option<[u8; 32]>,
    consensus: &NvExecution<NvProposers>,
) -> Result<(Vec<Client>, Vec<VerifiedClientBatch>), ClientBlockSyncError> {
    let clients = match decode_client_blocks_reply_exact(body, limit)? {
        Ok(clients) => clients,
        Err(peer_err) => return Err(ClientBlockSyncError::PeerError(peer_err)),
    };
    let batches = verify_client_stream(
        &clients,
        expected_parent_round,
        expected_parent_hash,
        consensus,
    )?;
    Ok((clients, batches))
}

/// Real `#115` `ConsensusHook` enforcing wire decoding (`node115-client-block-success`)
/// and pre-execution Quorum Certificate verification (`gossip::verify_execution` +
/// real secp256k1 signature recovery) with ZERO fallback to unsigned local blocks.
#[derive(Clone)]
pub struct QcConsensusHook {
    consensus: Arc<Mutex<NvExecution<NvProposers>>>,
    expected_parent_hash: Option<[u8; 32]>,
}

impl QcConsensusHook {
    pub fn new(consensus: Arc<Mutex<NvExecution<NvProposers>>>) -> Self {
        Self {
            consensus,
            expected_parent_hash: None,
        }
    }

    /// Bind the initial parent block digest expected for the first block of a
    /// single batch or stream verification call (not updated across separate calls).
    pub fn with_parent_hash(
        consensus: Arc<Mutex<NvExecution<NvProposers>>>,
        expected_parent_hash: [u8; 32],
    ) -> Self {
        Self {
            consensus,
            expected_parent_hash: Some(expected_parent_hash),
        }
    }

    /// Decode and verify a full `#115` `GossipRpcResponse::ClientBlocks` wire reply
    /// (`[0, 0, Vec<Client>]`) as one commit-proof-terminated batch.
    pub fn verify_wire_reply(
        &self,
        body: &[u8],
        limit: u64,
        expected_parent_round: u64,
    ) -> Result<(Vec<Client>, VerifiedClientBatch), ClientBlockSyncError> {
        let guard = self
            .consensus
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        verify_client_blocks_wire(
            body,
            limit,
            expected_parent_round,
            self.expected_parent_hash,
            &guard,
        )
    }

    /// Decode and verify a full `#115` `GossipRpcResponse::ClientBlocks` wire reply
    /// that may contain one or more `CommitProof` boundaries.
    pub fn verify_wire_stream(
        &self,
        body: &[u8],
        limit: u64,
        expected_parent_round: u64,
    ) -> Result<(Vec<Client>, Vec<VerifiedClientBatch>), ClientBlockSyncError> {
        let guard = self
            .consensus
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        verify_client_stream_wire(
            body,
            limit,
            expected_parent_round,
            self.expected_parent_hash,
            &guard,
        )
    }
}

impl ConsensusHook for QcConsensusHook {
    fn verify_client_block_batch(
        &self,
        start_height: u64,
        blocks: &[ByteVec],
    ) -> Result<(), NodeError> {
        let expected_parent_round = start_height.checked_sub(1).ok_or_else(|| {
            NodeError::QueryClientBlocks("start round must be >= 1 for #115 ClientBlocks".into())
        })?;
        if blocks.is_empty() {
            return Err(NodeError::QueryClientBlocks("empty ClientBlocks batch".into()));
        }
        let mut clients = Vec::with_capacity(blocks.len());
        for (offset, raw) in blocks.iter().enumerate() {
            let client = decode_single_client_wire(&raw.0, MAX_CHECKPOINT_BYTES).map_err(|e| {
                NodeError::QueryClientBlocks(format!(
                    "invalid #115 Client wire encoding at offset {offset}: {e}"
                ))
            })?;
            clients.push(client);
        }
        let guard = self
            .consensus
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        verify_client_stream(
            &clients,
            expected_parent_round,
            self.expected_parent_hash,
            &guard,
        )
        .map(|_| ())
        .map_err(|e| NodeError::QueryClientBlocks(e.to_string()))
    }
}

/// Prefix for canonical `#115` verified client block payloads carrying real
/// `Header.timestamp`, block digest, proposer, and raw `Client.attachments`
/// (which may carry real `#115` `SignedActionBundle` payloads at `0x36abb10`).
pub(crate) const VERIFIED_CLIENT_PAYLOAD_TAG: &[u8; 8] = b"HL115CB1";

/// Minimum total byte length enforced by `#115` `SignedActionBundle::decode` (`0x36abb10`).
pub const MIN_SIGNED_ACTION_BUNDLE_BYTES: usize = 135;

/// Decoded `#115` `SignedActionBundle` (`0x36abb10` / `0x38d8420` / `0x38d96c0`)
/// recovered from a `Client.attachments` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedClientBundle<'a> {
    pub broadcaster: [u8; 20],
    pub broadcaster_nonce: u64,
    /// Each action in the named MessagePack form that is signed, and its record.
    /// The record's own `action` is empty: a compact body has no such bytes to borrow.
    signed: Vec<(Cow<'a, [u8]>, WireSignedAction<'static>)>,
}

impl DecodedClientBundle<'_> {
    pub fn actions(&self) -> impl Iterator<Item = WireSignedAction<'_>> {
        self.signed.iter().map(|(action, record)| WireSignedAction {
            action,
            ..*record
        })
    }
}

/// Decoded `VERIFIED_CLIENT_PAYLOAD_TAG` (`HL115CB1`) payload view for `block_actions::plan`.
pub(crate) struct VerifiedClientPayload<'a> {
    pub timestamp_secs: i64,
    pub timestamp_nanos: u32,
    pub attachments: Vec<([u8; 32], &'a [u8])>,
}

fn write_msgpack_array_len(out: &mut Vec<u8>, len: usize) -> Result<(), ClientBlockSyncError> {
    let n = u32::try_from(len)
        .map_err(|_| ClientBlockSyncError::Decode("action bundle count exceeds u32".into()))?;
    if n < 16 {
        out.push(0x90 | (n as u8));
    } else if n <= u16::MAX as u32 {
        out.push(0xdc);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else {
        out.push(0xdd);
        out.extend_from_slice(&n.to_be_bytes());
    }
    Ok(())
}

fn write_msgpack_usize(out: &mut Vec<u8>, value: usize) -> Result<(), ClientBlockSyncError> {
    let n = u64::try_from(value)
        .map_err(|_| ClientBlockSyncError::Decode("action span exceeds u64".into()))?;
    if n <= 0x7f {
        out.push(n as u8);
    } else if n <= u8::MAX as u64 {
        out.push(0xcc);
        out.push(n as u8);
    } else if n <= u16::MAX as u64 {
        out.push(0xcd);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else if n <= u32::MAX as u64 {
        out.push(0xce);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else {
        out.push(0xcf);
        out.extend_from_slice(&n.to_be_bytes());
    }
    Ok(())
}

/// Encode signed actions into the real `#115` `SignedActionBundle` wire format
/// decoded by `0x36abb10` / `0x38d8420` / `0x38d96c0` (`kind = 0` MessagePack
/// action body at `0x36b6980`).
///
/// `sign_broadcaster` receives `keccak256(signed_prefix)` and returns the
/// broadcaster signature in `#115` native little-endian `(r_le, s_le, v)` layout.
pub fn encode_signed_action_bundle(
    actions: &[WireSignedAction<'_>],
    broadcaster_nonce: u64,
    sign_broadcaster: impl FnOnce(&[u8; 32]) -> [u8; 65],
) -> Result<Vec<u8>, ClientBlockSyncError> {
    let mut lengths = Vec::with_capacity(actions.len());
    let mut payload = Vec::new();
    for action in actions {
        let start = payload.len();
        let mut r_be = [0u8; 32];
        let mut s_be = [0u8; 32];
        for i in 0..32 {
            r_be[i] = action.signature[31 - i];
            s_be[i] = action.signature[63 - i];
        }
        payload.extend_from_slice(&r_be);
        payload.extend_from_slice(&s_be);
        payload.push(action.signature[64]);
        payload.extend_from_slice(&action.nonce.to_be_bytes());
        match action.vault_address {
            None => payload.push(0),
            Some(addr) => {
                payload.push(1);
                payload.extend_from_slice(&addr);
            }
        }
        payload.push(u8::from(action.is_frontend));
        match action.expires_after {
            None => payload.push(0),
            Some(exp) => {
                payload.push(1);
                payload.extend_from_slice(&exp.to_be_bytes());
            }
        }
        // `0x38d96c0` kind 0 -> `0x36b6980` MessagePack `Action::deserialize`.
        payload.push(0);
        payload.extend_from_slice(action.action);
        let span_len = payload.len() - start;
        if span_len < 76 {
            return Err(ClientBlockSyncError::Decode(format!(
                "encoded action span shorter than #115 minimum 76 bytes: {span_len}"
            )));
        }
        lengths.push(span_len);
    }

    let mut header = Vec::new();
    write_msgpack_array_len(&mut header, lengths.len())?;
    for len in lengths {
        write_msgpack_usize(&mut header, len)?;
    }
    // `#115` `0x36abb10` requires >= 135 bytes and `0x32679a0` tolerates trailing
    // bytes inside the declared header when encoding an empty bundle.
    let min_signed_prefix = MIN_SIGNED_ACTION_BUNDLE_BYTES - 65;
    let current_prefix = 4 + header.len() + payload.len() + 8;
    if current_prefix < min_signed_prefix {
        header.resize(header.len() + (min_signed_prefix - current_prefix), 0);
    }
    let header_len = u32::try_from(header.len())
        .map_err(|_| ClientBlockSyncError::Decode("bundle header exceeds u32".into()))?;

    let mut out = Vec::with_capacity(4 + header.len() + payload.len() + 8 + 65);
    out.extend_from_slice(&header_len.to_be_bytes());
    out.extend_from_slice(&header);
    out.extend_from_slice(&payload);
    out.extend_from_slice(&broadcaster_nonce.to_be_bytes());

    let digest = node115_consensus::nested_certificate::keccak::keccak256(&out);
    let sig_le = sign_broadcaster(&digest);
    let mut r_be = [0u8; 32];
    let mut s_be = [0u8; 32];
    for i in 0..32 {
        r_be[i] = sig_le[31 - i];
        s_be[i] = sig_le[63 - i];
    }
    out.extend_from_slice(&r_be);
    out.extend_from_slice(&s_be);
    out.push(sig_le[64]);
    Ok(out)
}

/// Decode a single `#115` `Client.attachments` payload as a `SignedActionBundle`
/// (`0x36abb10` -> `0x1536a90` broadcaster recovery -> `0x38d8420` -> `0x38d96c0`
/// body: MessagePack, the compact order form or the packed MultiSig record). Returns
/// `None` on any invalid bundle, matching `#115` `0x4fad390` (`0x4fad4a6` drops
/// non-`0x1a2` attachments).
pub fn decode_signed_action_bundle<'a>(
    bytes: &'a [u8],
    curve: &node115_consensus::RecoveryContext,
) -> Option<DecodedClientBundle<'a>> {
    let bundle = SignedActionBundle::decode(bytes, curve, |form, body| {
        // 0x38d8634 passes 1: a MultiSig is permitted here.
        let named = match SignedBody::decode_form(form, body, true).ok()? {
            SignedBody::MessagePack(action) => action,
            compact => Cow::Owned(compact.named()?.into_owned()),
        };
        NamedAction::parse(&named)?;
        Some(named)
    })?;
    let broadcaster = *bundle.broadcaster();
    let broadcaster_nonce = bundle.broadcaster_nonce;
    let signed = bundle
        .signed_actions
        .into_iter()
        .map(|sa| {
            let record = WireSignedAction {
                signature: sa.signature_le(),
                vault_address: sa.vault_address(),
                action: &[],
                is_frontend: sa.is_frontend,
                nonce: sa.nonce,
                expires_after: sa.expires_after,
            };
            (sa.action, record)
        })
        .collect();
    Some(DecodedClientBundle {
        broadcaster,
        broadcaster_nonce,
        signed,
    })
}

/// Parse a `VERIFIED_CLIENT_PAYLOAD_TAG` (`HL115CB1`) block payload back into its
/// `#115` header timestamp and raw attachment spans.
pub(crate) fn decode_verified_client_payload(payload: &[u8]) -> Option<VerifiedClientPayload<'_>> {
    let mut rest = payload.strip_prefix(VERIFIED_CLIENT_PAYLOAD_TAG)?;
    if rest.len() < 8 + 8 + 8 + 4 + 32 + 20 + 8 {
        return None;
    }
    let _round = u64::from_le_bytes(rest[0..8].try_into().ok()?);
    let _parent_round = u64::from_le_bytes(rest[8..16].try_into().ok()?);
    let timestamp_secs = i64::from_le_bytes(rest[16..24].try_into().ok()?);
    let timestamp_nanos = u32::from_le_bytes(rest[24..28].try_into().ok()?);
    let count = usize::try_from(u64::from_le_bytes(rest[80..88].try_into().ok()?)).ok()?;
    rest = &rest[88..];
    let mut attachments = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        if rest.len() < 40 {
            return None;
        }
        let hash: [u8; 32] = rest[0..32].try_into().ok()?;
        let len = usize::try_from(u64::from_le_bytes(rest[32..40].try_into().ok()?)).ok()?;
        rest = &rest[40..];
        if rest.len() < len {
            return None;
        }
        let (bytes, tail) = rest.split_at(len);
        attachments.push((hash, bytes));
        rest = tail;
    }
    if !rest.is_empty() {
        return None;
    }
    Some(VerifiedClientPayload {
        timestamp_secs,
        timestamp_nanos,
        attachments,
    })
}

/// Deterministic `evm_kvs` key recording the verified `#115` block digest for `round`.
pub(crate) fn client_block_hash_key(round: u64) -> Vec<u8> {
    let mut hash_key = Vec::with_capacity(18 + 8);
    hash_key.extend_from_slice(b"client_block_hash:");
    hash_key.extend_from_slice(&round.to_be_bytes());
    hash_key
}

/// Translate a verified `#115` `Client` into a deterministic `NodeBlock` for
/// `NodeEngine::apply_block_guarded`, returning `(NodeBlock, block_digest)`.
pub(crate) fn client_to_node_block(
    height: u64,
    client: &Client,
) -> Result<(NodeBlock, [u8; 32]), ClientBlockSyncError> {
    let parent = &client.block.header.parent;
    let parent_round = client_parent_round(parent);
    let round = client_block_round(parent);
    let block_hash = client_block_digest(&client.block.header);
    let timestamp_secs = client_timestamp_unix_seconds(client.block.header.timestamp)?;
    let timestamp_nanos = client.block.header.timestamp.nanoseconds;
    let proposer_id = u32::from_le_bytes(
        client.block.header.address[..4]
            .try_into()
            .expect("20-byte proposer address has 4-byte prefix"),
    );

    let tx_payload = if client.attachments.len() == 1
        && client.attachments[0].bytes.starts_with(b"HLNACT01")
    {
        client.attachments[0].bytes.clone()
    } else {
        let mut payload = Vec::with_capacity(96);
        payload.extend_from_slice(VERIFIED_CLIENT_PAYLOAD_TAG);
        payload.extend_from_slice(&round.to_le_bytes());
        payload.extend_from_slice(&parent_round.to_le_bytes());
        payload.extend_from_slice(&timestamp_secs.to_le_bytes());
        payload.extend_from_slice(&timestamp_nanos.to_le_bytes());
        payload.extend_from_slice(&block_hash);
        payload.extend_from_slice(&client.block.header.address);
        payload.extend_from_slice(&(client.attachments.len() as u64).to_le_bytes());
        for attachment in &client.attachments {
            payload.extend_from_slice(&attachment.hash);
            payload.extend_from_slice(&(attachment.bytes.len() as u64).to_le_bytes());
            payload.extend_from_slice(&attachment.bytes);
        }
        payload
    };

    let hash_key = client_block_hash_key(round);

    let block = NodeBlock {
        height,
        round,
        proposer_id,
        tx_payload,
        evm_kvs_writes: vec![(hash_key, block_hash.to_vec())],
    };
    Ok((block, block_hash))
}

#[cfg(test)]
mod tests {
    use super::*;
    use node115_client_block_success::QuorumVote;
    use node115_replay_wire_encoder::encode_client_blocks_error;

    #[test]
    fn signature_wire_conversion_round_trips_all_65_bytes() {
        let mut raw = [0u8; 65];
        for (i, byte) in raw.iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        let wire = consensus_sig_to_wire(&raw);
        assert_eq!(wire_sig_to_consensus(&wire), raw);
    }

    #[test]
    fn qc_normalization_keeps_last_row_per_signer_and_selects_ring_or_tree_at_64() {
        let make_vote = |id: u8, tag: u8| QuorumVote {
            signer: [id; 20],
            signature: wire::Signature {
                limbs: [u64::from(tag); 8],
                recovery: 27,
            },
        };
        let qc = QuorumCertificate {
            fields: [1, 0, 5, 4, 0],
            hash: [0xaa; 32],
            votes: vec![
                make_vote(2, 10),
                make_vote(1, 20),
                make_vote(2, 99), // replaces earlier signer 2
            ],
        };
        let cert = wire_qc_to_certificate(&qc);
        let SigMap::Ring { rows, head, len } = &cert.sigs else {
            panic!("<= 64 unique signers must select SigMap::Ring");
        };
        assert_eq!((*head, *len), (0, 2));
        assert_eq!(rows[0].key, [1; 20]);
        assert_eq!(rows[0].sig[0], 20);
        assert_eq!(rows[1].key, [2; 20]);
        assert_eq!(rows[1].sig[0], 99);

        // 65 wire rows with 1 duplicate -> 64 unique -> Ring; 65 unique -> Tree.
        let mut votes_64_unique: Vec<_> = (0u8..64).map(|i| make_vote(i, 1)).collect();
        votes_64_unique.push(make_vote(0, 2));
        let cert_64 = wire_qc_to_certificate(&QuorumCertificate {
            votes: votes_64_unique,
            ..qc.clone()
        });
        assert!(matches!(cert_64.sigs, SigMap::Ring { len: 64, .. }));

        let votes_65_unique: Vec<_> = (0u8..65).map(|i| make_vote(i, 1)).collect();
        let cert_65 = wire_qc_to_certificate(&QuorumCertificate {
            votes: votes_65_unique,
            ..qc
        });
        assert!(matches!(cert_65.sigs, SigMap::Tree(ref map) if map.len() == 65));
    }

    #[test]
    fn exact_reply_decoder_decodes_peer_errors_and_rejects_trailing_bytes() {
        let encoded_err = encode_client_blocks_error(5, Some([7, 7])).unwrap();
        assert_eq!(
            decode_client_blocks_reply_exact(&encoded_err, 4096)
                .unwrap()
                .unwrap_err(),
            ClientBlocksError::RoundTooSmall {
                start_round: 7,
                first_parent_round: 7,
            }
        );
        let mut trailing_err = encoded_err;
        trailing_err.push(0x99);
        assert!(matches!(
            decode_client_blocks_reply_exact(&trailing_err, 4096),
            Err(ClientBlockSyncError::TrailingBytes { remaining: 1 })
        ));

        // Empty success reply with trailing byte is rejected by exact decoder,
        // while prefix decoder mirrors #115's decode_from_slice prefix read.
        assert!(matches!(
            decode_client_blocks_reply_exact(&[0, 0, 0, 99], 64),
            Err(ClientBlockSyncError::TrailingBytes { remaining: 1 })
        ));
        assert_eq!(decode_client_blocks_reply(&[0, 0, 0, 99], 64).unwrap(), Ok(vec![]));
    }

    #[test]
    fn timestamp_millis_round_trips_and_rejects_corrupt_packed_date() {
        let ts = admit_timestamp(1_735_689_600, 123_000_000).unwrap();
        assert_eq!(client_timestamp_unix_seconds(ts).unwrap(), 1_735_689_600);
        assert_eq!(client_timestamp_millis(ts).unwrap(), 1_735_689_600_123);
        let pre_epoch = admit_timestamp(-86_400, 500).unwrap();
        assert_eq!(client_timestamp_unix_seconds(pre_epoch).unwrap(), -86_400);
        assert!(matches!(
            client_timestamp_millis(pre_epoch),
            Err(ClientBlockSyncError::InvalidTimestamp)
        ));
        let corrupt = AdmittedTimestamp {
            packed_date: 0,
            second_of_day: 0,
            nanoseconds: 0,
        };
        assert!(matches!(
            client_timestamp_millis(corrupt),
            Err(ClientBlockSyncError::InvalidTimestamp)
        ));
    }
}
