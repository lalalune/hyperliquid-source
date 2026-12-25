//! Cohesive node #115 consensus library crate (`RE-008`).
//!
//! Joins the existing binary-backed #115 consensus micro-crates with
//! independently authored Rust reconstructions of:
//! - [`round_progression`]: jailed-validator history lookup (`0x595c3a0`),
//!   TC high-QC selection (`0x5960010`), timeout quorum + 1/3 amplification
//!   (`0x2e112f0`), local timeout broadcast (`0x2e154e0`), and round
//!   advancement (`0x2e19920`);
//! - [`admission`]: signed block (`0x57e8970` / `0x2786870`) and timeout
//!   message (`0x2786a20`) admission front ends;
//! - [`block_rules`]: block validation rules (`0x59d6b80`, `signed.rs:194`);
//! - [`commit`]: HotStuff-2 certified two-chain commit rule (`0x2e157c0`),
//!   128-bit strict 2/3 stake quorum (`0x4d3e1a0`), and `register_block`
//!   stale/duplicate guards (`0x2e1da10`);
//! - [`error_serialize`]: 46-variant consensus `Error` `serde_json::Value`
//!   serializer (`0x5a758f0..0x5a77000`, `5,904 B`);
//! - [`expensive_status`]: validator connectivity monitor, horizon status,
//!   next-proposer schedule, and `DailyLiner` status writer (`0x2e11b00..0x2e13c3a`,
//!   `8,506 B`, `node/src/consensus/state.rs:495`);
//! - [`heartbeat`]: validator heartbeat liveness window (`0x5a71e20` / `0x5a71ee0`,
//!   180-second lookback `0xb4` and `"validator_latency_ema"` tracking);
//! - [`override_watch`]: `consensus_override_fraction` watcher (`0x5a794a0`);
//! - [`proposer`]: deterministic stake-weighted proposer selection (`0x595cb30`);
//! - [`state_queries`]: proposer, stake and jailed queries of the timer
//!   (`0x2e1b5a0`, `0x2e11140`, `0x2e19800`);
//! - [`tc_verify`]: timeout certificate verification (`0x5960390` + `0x564b510`);
//! - [`timeout_flow`]: first-timer polling selector (`0x2cdca20`) and
//!   saturating timeout counter (`0x2e098e0` arm `0x8000000000000006`);
//! - [`voting`]: HotStuff voting (`0x2e07a00`), QC equivocation detection
//!   (`0x2e08750` / `0x2e1fe30`), and uncommitted ancestor walk (`0x2e20b00`);
//! - [`wire_codec`]: 5-variant bincode signing payload serializer (`0x5823db0`)
//!   and `try_propose` pre-proposal guards (`0x2e13ea0`).
//!
//! All semantics are bound to Linux x86-64 node #115
//! (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
//! [`signing`] supplies the five signing encoders and secp256k1 recovery.
//! Networking and runtime timers remain explicit boundaries.
#![forbid(unsafe_code)]

pub mod admission;
pub mod block_rules;
pub mod certificate_decode;
pub mod commit;
pub mod error_serialize;
pub mod event_loop;
pub mod expensive_status;
pub mod heartbeat;
pub mod heartbeat_refresh;
pub mod liner;
pub mod override_watch;
pub mod proposer;
pub mod round_progression;
pub mod rpc_block;
pub mod rpc_prefix;
pub mod rpc_store;
pub mod rpc_updates;
pub mod signature_decode;
pub mod signing;
pub mod state_queries;
pub mod tc_dispatch;
pub mod tc_verify;
pub mod timeout_flow;
pub mod voting;
pub mod wire_codec;

// Re-export integrated node #115 consensus micro-crates for downstream
// `node-runtime` and `storage-abci` callers.
pub use node115_certificate_caller as certificate_caller;
pub use node115_certificate_long_sort as certificate_long_sort;
pub use node115_consensus_batch_floor as batch_floor;
pub use node115_consensus_timer_conversion as timer_conversion;
pub use node115_execution_history_selection as execution_history_selection;
pub use node115_execution_order as execution_order;
pub use node115_nested_certificate_decision as nested_certificate;
pub use node115_stake_predicate as stake_predicate;
pub use node115_varint_buffer_writer as varint_writer;
pub use node115_vote_eligibility as vote_eligibility;

// Core consensus types & entrypoints surfaced directly at crate root.
pub use admission::{
    AdmissionPrimitives, BlockAdmissionError, BlockEnvelope, BlockRules, SignedBlockInput,
    SignedTimeoutInput, TimeoutAdmissionError, TimeoutDigestPayload, admit_signed_block,
    admit_signed_timeout, select_block_certificate_round, verify_signed_block,
};
pub use block_rules::{
    BlockJustification, BlockProposerProvider, BlockRuleError, ConsensusBlock, MAX_BLOCK_TX_HASHES,
    verify_block_rules,
};
pub use commit::{
    CertifiedBlockNode, REGISTER_TAG_NOT_NEW, REGISTER_TAG_STALE, RegisterBlockOutcome,
    TwoChainCommitOutcome, TwoChainCommitStore, block_round_from_parent_cert,
    has_strict_two_thirds_quorum_u128,
};
pub use certificate_decode::{
    CertificateRead, OptionalCertificateError, OptionalCertificateRead, TimeoutCertificateRead,
    decode_certificate_prefix, decode_optional_certificate_prefix, decode_timeout_certificate_prefix,
};
pub use error_serialize::{
    CONSENSUS_ERROR_VARIANT_COUNT, ConsensusError, ConsensusHardfork, ConsensusNodeIp,
    ErrorJsonValue, format_hex_prefixed, format_ipv4, serialize_consensus_error_json,
    serialize_consensus_error_value,
};
pub use expensive_status::{
    DISCONNECTED_HOME_ALERT_PREFIX, DISCONNECTED_ROUND_GAP, EXECUTION_FINAL_OFFSET,
    EXPENSIVE_STATUS_METRIC_ID, ExpensiveStatusError, ExpensiveStatusProvider,
    ExpensiveStatusReport, ExpensiveStatusSnapshot, ExpensiveStatusState, HorizonStatus,
    NEXT_PROPOSERS_WINDOW, NonLocalChainSite, RotationPlan, StatusLinerState, StatusTimestamp,
    VALIDATOR_SET_FINAL_OFFSET, compute_final_until, compute_horizon_margin, is_pair_disconnected,
    monotonic_elapsed_secs, write_expensive_status,
};
pub use heartbeat::{
    HEARTBEAT_WINDOW_SECS, HeartbeatClass, HeartbeatError, HeartbeatRows, HeartbeatSample,
    HeartbeatTracker, VALIDATOR_LATENCY_EMA_KEY, ValidatorHeartbeatRecord, query_heartbeat_rows,
};
pub use nested_certificate::{
    Certificate, Context, Output as CertificateDecisionOutput, Rejection as CertificateRejection,
    StakeSetProvider, Verdict as CertificateVerdict, decide_nested, verify as verify_certificate,
};
pub use proposer::{
    PreparedWeights, ProposerError, ProposerScheduleHistory, ScheduleEvent, StakeRow,
    TAG_PROPOSER_EMPTY_SCHEDULE, TAG_PROPOSER_MISSING_HISTORY, TAG_PROPOSER_SELECTED,
    build_schedule, event_order, event_point_bits, history_query, history_warning_limit,
    prepare_weights, select_proposer,
};
pub use round_progression::{
    Address, AdvanceRoundReport, AdvanceTransitionKind, BuiltTimeoutCertificate, JailedHistory,
    JailedLookupError, JailedLookupOutcome, OutboundMessageKind, ProposerProvider, RoundMetricCode,
    RoundState, TimeoutCheckOutcome, TimeoutEntry, TimeoutQuorumChecker, TimeoutStakeError,
    TimeoutStakes, advance_round, check_timeout_quorum_and_advance, jailed_validators_query_round,
    local_timeout_broadcast_plan, select_highest_qc_timeout, should_amplify_timeout,
};
pub use signature_decode::{SignatureRead, SignatureReadError, decode_signature_prefix};
pub use signing::{
    RecoveryContext, SigningMessage, SnapshotMap, StatusSigningPayload, StatusSnapshot,
    verification_primitives,
};
pub use tc_verify::{
    TcSignatureEntry, TcVerifyError, VerifiableTimeoutCertificate, verify_timeout_certificate,
};
pub use timeout_flow::{
    SelectorOutcome, TimeoutCounterOutcome, TimerArm, TimerState, poll_timer_arms,
    saturating_timeout_tick,
};
pub use voting::{
    AncestorChainOutcome, GENESIS_HASH, HotStuffVoteState, MAX_BLOCK_TX_BYTES,
    MAX_FUTURE_BLOCK_DRIFT_NANOS, MAX_FUTURE_BLOCK_DRIFT_SECS_BITS, PendingBlockHeader,
    ProcessQcOutcome, QcEquivocationAlert, QcSummary, TryVoteOutcome, VOTE_PACING_DELAY_NANOS,
    VOTE_PACING_DELAY_SECS_BITS,
};
pub use wire_codec::{
    PeerMsgSigningPayload, SIGNING_TAG_BLOCK, SIGNING_TAG_PEER_MSG, SIGNING_TAG_STATUS,
    SIGNING_TAG_TIMEOUT, SIGNING_TAG_VOTE, TimeoutSigningPayload, TryProposeDecision,
    VoteSigningPayload, encode_block_signing_payload, evaluate_try_propose_guards,
    write_varint_u32, zigzag_encode_i64,
};
