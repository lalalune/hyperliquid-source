//! Independently authored Rust reconstruction of Hyperliquid node #115 runtime
//! (`node-runtime`, target SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
//!
//! Unifies CLI parsing & validation, startup output/directory admission, `NodePort`
//! assignments, `GossipConfigInner` & mtime hot-reload, firewall IP diffing,
//! peer discovery, block synchronization with `BlockSink`/`ConsensusHook` seams,
//! and restart backoff/threshold handling over `net-utils` and `bincode-fork`.

#![forbid(unsafe_code)]

pub mod artifact;
pub mod aux;
pub mod channel;
pub mod cli;
pub mod connections;
pub mod error;
pub mod firewall;
pub mod gossip_config;
pub mod gossip_rpc;
pub mod home_node;
pub mod home_validator;
pub mod local_abci_state;
pub mod node_port;
pub mod peer_report;
pub mod peer_sync;
pub mod restart;
pub mod stream_msg;
pub mod time_lock;
pub mod writer_pending;

pub use artifact::{
    ARTIFACT_POLL_INTERVAL_SECS, ArtifactUpdater, GossipArtifact, GossipArtifactIo,
    GossipArtifactRequest, GossipArtifacts, INDEX_DID_NOT_INCREASE_MSG, IndexedArtifact,
    IndexedArtifactContent, NODE_ARTIFACT_DIR, NODE_METADATA_FILENAME, SignedGossipArtifact,
    VISOR_METADATA_FILENAME,
};
pub use aux::{
    AUX_BATCH_VS_STREAM_CONFLICT_MSG, AUX_OUTPUT_STREAMS, AuxStreamConfig, GroupAndSeqSampler,
    GroupSeqStats, NESTED_RUNTIME_ERROR_MSG, PriorityChannel, block_on_sync,
};
pub use bincode_fork;
pub use cli::{
    Chain, CliArgs, Command, NODE115_BUILD_STAMP, PROGRAM_ABOUT, PROGRAM_NAME, PROGRAM_VERSION,
    parse_args, replica_style_str,
};
pub use connections::{
    COLD_QUORUM_DIR, CONNECTION_CHECKS_TIMEOUT_SECS, CachedGossipState, ColdQuorum,
    ColdQuorumArcPayload, ColdSnapshot,
    ConnectionRegistry, ConnectionRejectReason, EvmCheckpointHome, EvmCheckpointStore,
    EvmKvsSource, GossipListener, GossipNext, GossipPeerPolicy, GossipSession, GossipSnapshot,
    GossipStateRestore, HANDLE_NODE_CONNECTION_TIMEOUT_SECS, INITIAL_NV_STREAM_GREETING_SRC,
    LoadedColdQuorum, PeerRejectReason, ReceivedGossipState, RestoredGossipState,
    SignatureListResult, StateMapPolicy, StateQuorum, StateVote, cold_quorum_path,
    load_cold_quorum, recv_evm_kvs_pages, state_quorum, state_signature_quorum,
};
pub use error::NodeError;
pub use firewall::{
    FIREWALL_ALERT_SKIP_AWS_MASK, FIREWALL_ALERT_SKIP_AWS_MAX, FIREWALL_EXTRA_ALERT_THRESHOLD,
    FIREWALL_MISMATCH_ALERT_MSG, FirewallAlertEvaluation, FirewallDiff, FirewallEntry, FirewallIps,
    PUBLISHER_VISOR_TIME_LOCK_DIR, UNREACHABLE_PEERS_MSG, VISOR_STAGING_NOT_READY,
    VISOR_TIME_LOCK_DIR, check_peer_reachability, evaluate_firewall_mismatch_alert,
    is_rfc1918_private, lookup_ip_disallowed, skips_firewall_mismatch_alert,
};
pub use gossip_config::{
    GossipConfigInner, GossipConfigReloader, OVERRIDE_GOSSIP_CONFIG_FILENAME, metadata_gate_opens,
};
pub use local_abci_state::{
    APPLYING_HARDFORK_MSG, INITIALIZING_FOR_UPGRADE_MSG, INITIALIZING_WITH_LOCAL_STATE_MSG,
    INSUFFICIENT_RPC_STATUSES_MSG, LOCAL_HEIGHT_STALE_HARDFORK_MSG,
    LOCAL_HEIGHT_TOO_FAR_BEHIND_MSG, LocalAbciCheckpoint, LocalAbciSnapshot, LocalStateDecision,
    LocalStatusPlan, MAX_LOCAL_HEIGHT_LAG, MIN_VALID_RPC_STATUSES, STATUS_QUERY_TIMEOUT,
    STATUS_RETRY_DELAY, UPGRADE_ROUND_WINDOW, evaluate_local_abci_state,
    query_local_abci_state_once,
};
pub use net_utils;
pub use node_port::NodePort;
pub use node115_cli_validators as cli_validators;
pub use node115_startup_output::{OutputSettings, ReplicaStyle, StyleError};
pub use peer_sync::{
    AcceptAllConsensus, BlockSink, ConsensusHook, MemoryBlockStore, PeerTable, discover_peers_from,
    query_gossip_status, serve_one_gossip_rpc, sync_client_blocks,
};
pub use restart::{DEFAULT_RESTART_CAP_SECS, RestartSupervisor, WaitPlan};
pub use stream_msg::{
    AbciLatencySampler, EvmKvsPairs, ReplicaStreamRecord, SharedStreamMsg,
    exchange_abci_stream_greeting, recv_evm_kvs_stream, serve_abci_stream_greeting,
    serve_evm_kvs_stream,
};
