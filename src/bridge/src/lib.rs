#![forbid(unsafe_code)]
//! Node #115 `bridge` component reconstruction (`l1/src/bridge2.rs`,
//! `l1/src/bridge_request.rs`).
//!
//! Target: Linux x86-64 node #115
//! (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

pub mod contracts;
pub mod deposit_votes;
pub mod dvp;
pub mod dvs;
pub mod eth_event;
pub mod finalize_set;
pub mod finalize_vote;
pub mod hard_quorum;
pub mod finalized_withdrawal;
pub mod raw_signature_tracker;
pub mod machine;
pub mod request;
pub mod state;
pub mod state_rmp;
pub mod serialize;
pub mod sig_trackers_115;
pub mod small_map;
pub mod stats;
pub mod tracker_field;
pub mod vote_decision;

pub use machine::{
    has_bridge_quorum, has_bridge_quorum_for_voters, Bridge2State, BridgeMachineError, BridgeTime,
    BridgeVoteOutcome, DepositOutcome, DepositVotePayload, EpochVotes, EthEventKey, FinishedDeposit,
    PendingWithdrawal, SignatureRound, ValidatorKey,
    ValidatorSetSnapshot, ValidatorSetUpdate, ValidatorStake, BRIDGE2_AMOUNT_EXCLUSIVE_MAX,
    BRIDGE2_ERR_AMOUNT_OUT_OF_RANGE, BRIDGE2_ERR_MISSING_OR_FINALIZED_WITHDRAWAL,
    BRIDGE2_ERR_RECOVERY_FAILED, BRIDGE2_ERR_SIGNER_MISMATCH, BRIDGE2_ERR_VALIDATOR_SET_MISMATCH,
    BRIDGE2_FIELD_OFFSETS,
};

pub use deposit_votes::{DepositElectorate, DepositTracker, DepositVoteKey, DepositVoter};
pub use contracts::{
    canonical_bridge2_address, canonical_usdc2_address, embedded_contract_by_key,
    BRIDGE2_MAINNET_ADDRESS, BRIDGE2_MAINNET_ADDRESS_HEX, BRIDGE2_MAINNET_KEY,
    BRIDGE2_TESTNET_ADDRESS, BRIDGE2_TESTNET_ADDRESS_HEX, BRIDGE2_TESTNET_KEY,
    CONTRACT_ADDRESSES_FALLBACK_SUBDIR, USDC2_MAINNET_ADDRESS, USDC2_MAINNET_ADDRESS_HEX,
    USDC2_MAINNET_KEY, USDC2_TESTNET_ADDRESS, USDC2_TESTNET_ADDRESS_HEX, USDC2_TESTNET_KEY,
};
pub use eth_event::{EthEventId, VoteEthDepositAction};
pub use node115_bridge_event_name_decoder::Node115BridgeEvent;
pub use node115_bridge_preimage::{inner_digest as bridge_preimage_digest, preimage as bridge_preimage};
pub use node115_bridge_request_abi::{
    encode_request_withdrawal, DYNAMIC_OFFSET as REQUEST_WITHDRAWAL_DYNAMIC_OFFSET,
    ENCODED_LEN as REQUEST_WITHDRAWAL_ENCODED_LEN, REQUEST_LABEL as REQUEST_WITHDRAWAL_LABEL,
};
pub use node115_bridge_request_mutation::{
    apply as apply_bridge_request_mutation, FreshValue as BridgeRequestFreshValue,
    Key as BridgeRequestKey, Request as WithdrawalMutationRequest,
    State as WithdrawalMutationState, Stop as WithdrawalMutationStop,
};
pub use node115_bridge_word_flatten::{
    build as flatten_bridge_words, Preimage as FlattenedBridgePreimage,
};
pub use node115_token_id::{keccak256, Keccak256};
pub use request::{
    arb_chain_id_for, bridge2_contract_lookup_key, BridgeAgentPayload, BridgeRequest, BridgeRole,
    ARB_MAINNET_CHAIN_ID, ARB_SEPOLIA_CHAIN_ID, BRIDGE_AGENT_SOURCE,
};
pub use sig_trackers_115::{
    should_sample_post_loop, BridgeSigTracker, EpochSigTracker115, SigTrackerAuthority,
    SigTrackerEntry, SigTrackerOutcome, SigTrackerStep, SigValidatorKey, SigVotedValue,
    WithdrawalSigTracker115, SIG_TRACKER_EPOCH_END_VA, SIG_TRACKER_EPOCH_ENTRY_VA,
    SIG_TRACKER_EPOCH_RESULT_BYTES, SIG_TRACKER_LOCATION_LINE, SIG_TRACKER_MISSING_EPOCH_CODE,
    SIG_TRACKER_NO_DECISION_SENTINEL, SIG_TRACKER_OUTSTANDING_VOTE_LIMIT,
    SIG_TRACKER_POST_LOOP_DOUBLE_BOUND, SIG_TRACKER_POST_LOOP_MAX_LEN_NO_SAMPLE,
    SIG_TRACKER_POST_LOOP_SAMPLE_LIMIT, SIG_TRACKER_QUORUM_WRAPPER_VA,
    SIG_TRACKER_WITHDRAWAL_END_VA, SIG_TRACKER_WITHDRAWAL_ENTRY_VA,
    SIG_TRACKER_WITHDRAWAL_RESULT_BYTES,
};
pub use state::{
    debit_bridge2_balance, BRIDGE2_ALL_15_FIELD_NAMES, BRIDGE2_DEPOSIT_RING_STRIDE,
    BRIDGE2_OK_DISCRIMINANT, BRIDGE2_SERIALIZED_FIELD_COUNT, BRIDGE2_SERIALIZED_NAMED_KEYS,
    BRIDGE2_WITHDRAWAL_BALANCE_BUG_MSG,
};
pub use stats::{
    update_deposit_validator_stats, BridgeStatsContext, BridgeStatsTwin, BridgeStatsUpdateSummary,
    ValidatorCounterMap, BRIDGE_STATS_CALLER_LOCATION, BRIDGE_STATS_CTX_INDEXMAP_OFFSET_A,
    BRIDGE_STATS_CTX_INDEXMAP_OFFSET_B, BRIDGE_STATS_DVP_NONE_NICHE_TAG,
    BRIDGE_STATS_INDEXMAP_BUCKET_STRIDE, BRIDGE_STATS_INDEXMAP_COUNTER_OFFSET,
    BRIDGE_STATS_INDEXMAP_KEY_OFFSET, BRIDGE_STATS_SIGNER_COUNTER_DECREMENT,
    BRIDGE_STATS_TWIN_A_RANGE, BRIDGE_STATS_TWIN_B_RANGE,
};
