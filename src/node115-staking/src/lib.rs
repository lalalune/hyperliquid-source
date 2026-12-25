//! Cohesive node #115 staking & validator lifecycle library crate (`RE-008`).
//!
//! Joins the ten existing binary-backed #115 staking/validator/governance
//! micro-crates with independently authored `#![forbid(unsafe_code)]` Rust
//! reconstructions of:
//! - [`jailing`]: 3-arm validator jailing/unjailing state machine (`0x3c3c260`),
//!   stake-weighted median `jail_until`, protected-validator guard (`0x3c35a10`),
//!   300-second manual unjail cooldown, and expiry pruning (`0x3c35fe0`);
//! - [`snapshot`]: epoch validator snapshot lookup (`0x36c8430`), epoch stake
//!   quorum check (`0x36c7f70`), unique profile extraction (`0x36c7b30`), and
//!   bidirectional address/key queries (`0x36ca5b0` / `0x36ca700`);
//! - [`admission`]: 5-class action signer admission gate (`0x2bdb230` /
//!   `0x4d907c0` / `0x36c2030`) with exact 92-entry class table (`0x79dd60`)
//!   and other-chain listed addresses (`0x464946..0x464982`);
//! - [`delegation`]: delegation/undelegation lifecycle (`0x2c68bb0` / `0x3c34fd0` /
//!   `0x4221f40` / `0x4221510` / `0x42258d0` / `0x4225a30`), 4-chain lockup table
//!   (`0x4578a0`), 1-year self-delegation lock (`0x459058`), and epoch-min tracking;
//! - [`governance`]: staking proposal creation gate (`0x3c348b0`, slot `0x64e5bd0`),
//!   governance voting with 4x long-term lockup multiplier (`0x3c33f10`), and
//!   expired-proposal pruning (`0x3c33520`);
//! - [`stake_requirement`]: 4-category x 4-chain stake-requirement pricing table
//!   (`0x294ceb0` / `0x235a050` / `0x2c58c70`, `0x602d1c` -> `0x457d00`/`0x457b00`/`0x457f00`)
//!   and `l1/src/staking.rs:325` saturating validator stake rollup (`0x3dd9480` / `0x4351de0`);
//! - [`validator_lifecycle`]: validator registration (`0x2c77640` / `0x4225b80`),
//!   profile/IPv4/commission validation (`0x469b540`), signer/IP cooldowns
//!   (`0x3c3d480`), and zero-delegation unregister guard (`0x144`);
//! - [`withdrawal_queue`]: CStaking unstaking queue (`0x3c3bbd0` / `0x36cb770` /
//!   `0x3c3b790`), 5-concurrent cap (`0x143`), long-term lockup (`0x141`), and
//!   7-day/300-second delay table (`0x450d00`);
//! - [`rewards`]: staking emission rate curve (`0x3c38360`: inverse-sqrt
//!   quadratic APR), periodic bucket dispatcher (`0x3c3f780`), reserve-capped
//!   reward staging (`0x422c320` / `0x3d66500`), commission & pro-rata delegator
//!   distribution (`0x422abf0`), and asymmetric `0.99` staking decay (`0x422a630`);
//! - [`end_block`]: those steps in the order of `0x3c3f780`, on one state.
//!
//! - [`register_validator`]: L1 validator-set registration (`0x36c8a10`, slot `0x64e7868`)
//!   with allowlist check, Curve25519/Ed25519 cofactored verification, ethabi/Keccak-256/EIP-712
//!   `Agent` digest, secp256k1 `ecrecover` (`0x1536a90`), and `L1Map` registration + retired-signer
//!   writer (`0x3c36ba0`) state transitions.
//!
//! All semantics are bound to Linux x86-64 node #115
//! (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
#![forbid(unsafe_code)]

pub mod admission;
pub mod delegation;
pub mod end_block;
pub mod governance;
pub mod jailing;
pub mod register_validator;
pub mod rewards;
pub mod snapshot;
pub mod stake_requirement;
pub mod validator_lifecycle;
pub mod withdrawal_queue;

// Re-export all integrated node #115 staking, validator, and governance micro-crates.
pub use node115_governance_codec as governance_codec;
pub use node115_governance_vote_state as governance_vote_state;
pub use node115_link_staking_state as link_staking_state;
pub use node115_staking_error_text as error_text;
pub use node115_staking_projection as projection;
pub use node115_staking_weight_comparison as weight_comparison;
pub use node115_validator_epoch_ring as epoch_ring;
pub use node115_validator_snapshot_publication as snapshot_publication;
pub use node115_validator_unregister as validator_unregister;
pub use node115_vote_choice_weight as vote_choice_weight;

pub use admission::{
    ACTION_CLASS_TABLE, ACTION_CLASS_TABLE_BASE, AdmissionError, AdmissionOutcome,
    OTHER_CHAIN_LISTED_ADDRESSES, SignerClass, STATUS_OK, STATUS_REFUSED, STATUS_UNKNOWN_USER,
    STATUS_UNAUTHORIZED_VALIDATOR, UserResolver, action_class, admit_signer,
};
pub use delegation::{
    ActiveValidatorStake, DELEGATION_LOCKUP_SECS_BITS, DelegationError, DelegationMode,
    DelegationState, EpochMinStake, SELF_DELEGATION_LOCK_SECS_BITS, StakingChain,
    TAG_ACTION_OK, TAG_ADD_RESULT_ERROR, TAG_DELEGATE_ZERO_AMOUNT, TAG_DELEGATIONS_DISABLED,
    TAG_INSUFFICIENT_BALANCE_DELEGATE, TAG_INSUFFICIENT_BALANCE_UNDELEGATE, TAG_LOCKUP_ACTIVE,
    TAG_MISSING_EPOCH_STATE, TAG_NATIVE_TOKEN_MISSING, TAG_SELF_DELEGATION_INSUFFICIENT,
    TAG_UNKNOWN_VALIDATOR, UserDelegation, ValidatorDelegationInfo, add_secs_saturating,
};
pub use governance::{
    GovVoteOutcome, GovernanceProposal, GovernanceState, LONG_TERM_VOTE_BOOST_OVERFLOW_SHIFT,
    LONG_TERM_VOTE_BOOST_SHIFT, MAX_ACTIVE_PROPOSALS_PER_USER, PROPOSAL_DESC_MAX_LEN,
    PROPOSAL_DESC_MIN_LEN, PROPOSAL_DURATION_MAIN_LONG_BITS, PROPOSAL_DURATION_MAIN_SHORT_BITS,
    PROPOSAL_DURATION_TEST_LONG_BITS, PROPOSAL_DURATION_TEST_SHORT_BITS,
    PROPOSAL_MIN_DELEGATED_STAKE, PROPOSAL_TITLE_MAX_LEN, PROPOSAL_TITLE_MIN_LEN, ProposalId,
    ProposalKind, ProposeError, RecordedVote, TAG_ALREADY_VOTED, TAG_GOV_OK,
    TAG_INSUFFICIENT_DELEGATIONS_TO_PROPOSE, TAG_INSUFFICIENT_DELEGATIONS_TO_VOTE,
    TAG_PROPOSAL_ALREADY_EXISTS, TAG_PROPOSAL_DESC_LEN, TAG_PROPOSAL_DOES_NOT_EXIST,
    TAG_PROPOSAL_TITLE_LEN, TAG_TOO_MANY_ACTIVE_PROPOSALS, TAG_VOTING_ALREADY_ENDED, VoteError,
    PROPOSAL_END_FALLBACK, apply_long_term_vote_boost, proposal_voting_duration_secs,
    validate_proposal_creation,
};
pub use stake_requirement::{
    STAKE_REQUIREMENT_CATEGORY_COUNT, STAKE_REQUIREMENT_UNIT_TABLE, StakeRequirementCategory,
    StakeRequirementError, TAG_MUL_RESULT_ERROR, category_required_stake,
    compute_stake_requirements, rollup_validator_stakes, unit_stake_requirement,
};
pub use jailing::{
    Address, JailingAction, JailingError, JailingState, JailingTime, MANUAL_UNJAIL_INTERVAL_SECS,
    STATUS_DISABLED, STATUS_JAILED_UNTIL, STATUS_MANUAL_UNJAIL_COOLDOWN,
    weighted_median_jail_until,
};
pub use register_validator::{
    EIP712_DOMAIN_CHAIN_ID, EIP712_DOMAIN_NAME, EIP712_DOMAIN_VERSION, EthSignature,
    INITIAL_VALIDATOR_STAKE, L1_MAP_DEMOTE_THRESHOLD, L1_MAP_PROMOTE_THRESHOLD, L1MapForm,
    RegisterValidatorAction, RegisterValidatorError, RegisteredValidatorState,
    TAG_INVALID_VALIDATOR_REGISTRATION_SIGNATURE, TAG_SIGNER_DOES_NOT_MATCH_EXPECTED_USER,
    TAG_UNABLE_TO_RECOVER_SIGNER, VALIDATOR_JOIN_PREFIX, ValidatorRegistryState,
    apply_retire_signer, ecrecover_eth_address, ed25519_decompress_pubkey,
    ed25519_verify_cofactored, eip712_agent_source, encode_validator_join_abi, keccak256,
    normalize_recovery_id, sha512, validator_join_connection_id, validator_join_eip712_digest,
};
pub use rewards::{
    COMMISSION_BPS_SCALE, DecayedStakeEntry, EMISSION_BASE_FACTOR, EMISSION_QUADRATIC_COEFF,
    MS_PER_SECOND, PeriodicTriggerMask, REWARD_FRACTION_CEILING, RewardEligibility, SECONDS_PER_YEAR,
    STAKING_DECAY_FACTOR, StakingPeriodicBuckets, ValidatorDistributionOutcome,
    apply_decay_staking_step, checked_epoch_stake_total, clamp_f64_to_u64,
    distribute_validator_staged_reward, reward_rate_per_step, stage_validator_rewards,
};
pub use snapshot::{
    EpochSnapshot, STATUS_MISSING_EPOCH, STATUS_NOT_VALIDATOR, SnapshotError, SnapshotStore,
    ValidatorEntry, ValidatorKey,
};
pub use validator_lifecycle::{
    MAX_COMMISSION_BPS, MAX_COMMISSION_INCREASE_BPS, MAX_INITIAL_WEI, MAX_REGISTERED_VALIDATORS,
    RegisteredValidator, TAG_ACTION_DISABLED_ON_CHAIN, TAG_CANNOT_UNREGISTER_WITH_DELEGATIONS,
    TAG_INVALID_INPUT, TAG_INVALID_INPUT_NUMBER, TAG_INVALID_VALIDATOR,
    TAG_OTHER_VALIDATOR_RECENT_SIGNER_OR_IP_CHANGE, TAG_TOO_MANY_VALIDATORS,
    TAG_VALIDATOR_ALREADY_REGISTERED, TAG_VALIDATOR_COMMISSION_INVALID, TAG_VALIDATOR_DESC_LEN,
    TAG_VALIDATOR_IP_ALREADY_USED, TAG_VALIDATOR_IP_NOT_GLOBAL, TAG_VALIDATOR_NAME_LEN,
    TAG_VALIDATOR_RECENT_SIGNER_OR_IP_CHANGE, TAG_VALIDATOR_SIGNER_ADDRESS_CONFLICT,
    TAG_VALIDATOR_SIGNER_ALREADY_USED,
    VALIDATOR_DESC_MAX_LEN, VALIDATOR_DESC_MIN_LEN, VALIDATOR_NAME_MAX_LEN, VALIDATOR_NAME_MIN_LEN,
    ValidatorLifecycleError, ValidatorLifecycleState, ValidatorProfileInput, ValidatorProfilePatch,
    is_global_ipv4,
    validate_validator_profile,
};
pub use withdrawal_queue::{
    MAX_CONCURRENT_WITHDRAWALS_PER_USER, PendingWithdrawalSummary, QueuedWithdrawal,
    TAG_INSUFFICIENT_WITHDRAW_BALANCE, TAG_LONG_TERM_STAKING_LOCKED,
    TAG_TOO_MANY_CONCURRENT_WITHDRAWALS, WITHDRAWAL_DELAY_LOCAL_MAINNET_BITS,
    WITHDRAWAL_DELAY_SANDBOX_TESTNET_BITS, WithdrawalQueueError, WithdrawalQueueState,
    withdrawal_delay_secs,
};
