#![forbid(unsafe_code)]
#![allow(dead_code)]

use core::cell::Cell;
use core::ffi::CStr;
use core::fmt::{self, Arguments};
use std::sync::LazyLock;

// ============================================================================
// 1. 33 consensus Rust 1.95.0 format_args! templates
// ============================================================================

#[inline(never)] pub fn fmt_01(a0: &u64, a1: &u64, a2: &u64, a3: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("{} @@ [committed_round: {}] @ [final_until: {}] @ [self.execution_round: {}]", a0, a1, a2, a3)) } // 0x430c2a
#[inline(never)] pub fn fmt_02(a0: &u64, a1: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("{}: running with wallet that is not a validator, address={}", a0, a1)) } // 0x4318ef
#[inline(never)] pub fn fmt_03(a0: &u64, a1: &u64, a2: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("{} @@ [public_ip: {}] @ [abci_node_ip: {}]", a0, a1, a2)) } // 0x43192a
#[inline(never)] pub fn fmt_04(a0: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("consensus/{}", a0)) } // 0x432ed3
#[inline(never)] pub fn fmt_05(a0: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("could not get public ip, not validating against abci state: {}", a0)) } // 0x434892
#[inline(never)] pub fn fmt_06(a0: &u64, a1: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("{}..{}", a0, a1)) } // 0x435d5c
#[inline(never)] pub fn fmt_07(a0: &u64, a1: &u64, a2: &u64, a3: &u64, a4: &u64, a5: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("{} @@ [after_round: {}] @ [until_block_hash: {}] @ [lowest_parent_round: {}] @ [request_reasons: {}] @ [blocks_and_txs.len(): {}]", a0, a1, a2, a3, a4, a5)) } // 0x437bb6
#[inline(never)] pub fn fmt_08(a0: &u64, a1: &u64, a2: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("observed qc for newer hardfork, crashing. current={}, observed={}, qc={}", a0, a1, a2)) } // 0x437ed9
#[inline(never)] pub fn fmt_09(a0: &u64, a1: &u64, a2: &u64, a3: &u64, a4: &u64, a5: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("{} @@ [block_hash: {}] @ [round: {}] @ [proposer: {}] @ [expected_proposer: {}] @ [validator_set_is_final: {}]", a0, a1, a2, a3, a4, a5)) } // 0x437f22
#[inline(never)] pub fn fmt_10(a0: &u64, a1: &u64, a2: &u64, a3: &u64, a4: &u64, a5: &u64, a6: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("{} WARN >>> {} @@ {} @@ [after_round: {}] @ [until_block_hash: {}] @ [lowest_parent_round: {}] @ [request_reasons: {}]\n\n", a0, a1, a2, a3, a4, a5, a6)) } // 0x438db3
#[inline(never)] pub fn fmt_11(a0: &u64, a1: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("({}, {})", a0, a1)) } // 0x438f75
#[inline(never)] pub fn fmt_12(a0: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("{}/override_consensus_rpc_c_signers.json", a0)) } // 0x43bf3d
#[inline(never)] pub fn fmt_13(a0: &u64, a1: &u64, a2: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("{}: public_ip does not match abci state. public_ip={} abci_node_ip={}", a0, a1, a2)) } // 0x43cede
#[inline(never)] pub fn fmt_14(a0: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("Querying {} for high round, is execution behind?", a0)) } // 0x43d23c
#[inline(never)] pub fn fmt_15(a0: &u64, a1: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("consensus connection bytes {}:{}", a0, a1)) } // 0x43e0ca
#[inline(never)] pub fn fmt_16(a0: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("InMsg({})", a0)) } // 0x43e409
#[inline(never)] pub fn fmt_17(a0: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("consensus rpc request {}", a0)) } // 0x43e435
#[inline(never)] pub fn fmt_18(a0: &u64, a1: &u64, a2: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("{} @@ [self.qc.round: {}] @ [executed_round: {}]", a0, a1, a2)) } // 0x43f1de
#[inline(never)] pub fn fmt_19(a0: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("BUG: unknown validator: {}", a0)) } // 0x43f6a7
#[inline(never)] pub fn fmt_20(a0: &u64, a1: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("replay/{}_{}", a0, a1)) } // 0x44046c
#[inline(never)] pub fn fmt_21(a0: &u64, a1: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("forward msgs from src={} to dest={}", a0, a1)) } // 0x44061c
#[inline(never)] pub fn fmt_22(a0: &u64, a1: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("{} -> {}: rpc", a0, a1)) } // 0x44065e
#[inline(never)] pub fn fmt_23(a0: &u64, a1: &u64, a2: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("{} @@ [self.round: {}] @ [affected_validators: {}]", a0, a1, a2)) } // 0x442416
#[inline(never)] pub fn fmt_24(a0: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("TcpClient read {}", a0)) } // 0x443411
#[inline(never)] pub fn fmt_25(a0: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("consensus msg {}", a0)) } // 0x449278
#[inline(never)] pub fn fmt_26(a0: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("consensus broadcast {}", a0)) } // 0x449289
#[inline(never)] pub fn fmt_27(a0: &u64, a1: &u64, a2: &u64, a3: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("{}: Bad certified hashes for round={}: {} != {}", a0, a1, a2, a3)) } // 0x449e8c
#[inline(never)] pub fn fmt_28(a0: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("consensus send {}", a0)) } // 0x449fbe
#[inline(never)] pub fn fmt_29(a0: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("Mempool({})", a0)) } // 0x44bd71
#[inline(never)] pub fn fmt_30(a0: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("HandleStateInput::{}", a0)) } // 0x44bf7c
#[inline(never)] pub fn fmt_31(a0: &u64, a1: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("{}: validator is not in node_ips: {}", a0, a1)) } // 0x44f546
#[inline(never)] pub fn fmt_32(a0: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("found disconnected validator pairs (dest -> source -> last_round) where either source or destination is home validator\n{:#?}", a0)) } // 0x616fb5
#[inline(never)] pub fn fmt_33(a0: &u64, a1: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("Node IPs missing in {}, defaulting to untrusted: {:#?}. Update this file ASAP to avoid excessive timeouts and potential jailing.", a0, a1)) } // 0x93ebd0

// ============================================================================
// 2. Numeric, float, C-string, and table constants
// ============================================================================

pub static RPC_RS_CSTR: &CStr = c"node/src/consensus/rpc.rs";
pub static F64_PAIR_0_0_9: [f64; 2] = [0.0, 0.9];
pub static F64_ONE_MINUS_0_9: f64 = 0.09999999999999999; // 0x3fb9999999999999
const _: () = assert!(F64_ONE_MINUS_0_9.to_bits() == 0x3fb9_9999_9999_9999);
pub static F64_3_5: f64 = 3.5;
pub static F64_0_7: f64 = 0.7;
pub static F64_0_3: f64 = 0.3;
pub static F64_900_0: f64 = 900.0;
pub static F64_0_005: f64 = 0.005;
pub static U64_TABLE_7: [u64; 7] = [1, 5, 2, 3, 4, 6, 7];
pub static NAIVE_DATETIME_UNIX_EPOCH: [u32; 3] = [0x00f6401a, 0, 0];

// ============================================================================
// 3. String literals
// ============================================================================

pub static RODATA_STRINGS: &[&str] = &[
    "AbciDigest",
    "AddTxCommitted",
    "AddTxDuplicate",
    "AddTxDuplicateBroadcasterNonce",
    "AddTxNotSignedAction",
    "Artifact",
    "BadBlockRound",
    "BadHeartbeatAckDestination",
    "Block",
    "BlockAlreadyRegistered",
    "BlockTcQcRound",
    "BlockTooManyTxs",
    "CONFIGURATION ERROR",
    "CertifiedRoundsOutOfOrder",
    "ClientBlock",
    "ClientBlockMissingCommitProof",
    "ClientBlockMissingTx",
    "ClientBlockQcHash",
    "ClientBlockQcRound",
    "ClientBlockTx",
    "ClientBlockTxHashes",
    "CommitProof",
    "CommitProofChildQc",
    "CommitProofConsecutive",
    "CommitProofGrandchildQc",
    "CommittedBlocks",
    "CommittedTxBytes",
    "CommittedTxs",
    "DroppedTxs",
    "Dropping tcp stream",
    "Dropping tcp stream over concurrency limit",
    "EmptyBlockTimer",
    "EmptyValidators",
    "Equivocation",
    "ExecutionState",
    "ExternalTx",
    "Failed to send tcp response",
    "HandleAllStateInputs",
    "Heartbeat",
    "HeartbeatAck",
    "Home validator has left the active set. May not have enough stake to be in active set.",
    "Home validator is inactive. May not have enough stake to be in active set.",
    "Hyperliquid Consensus Payload",
    "Incoming tcp stream",
    "JailVoteTimer",
    "L1Hash",
    "Making request",
    "MissingValidatorSetRound",
    "NoClientBlocks",
    "NodeMsgDeserialize",
    "Not sending heartbeat because execution round is far behind qc",
    "NotNew",
    "OutMsgConcise",
    "Outbound response",
    "Peer response",
    "Peer timed out",
    "PeriodicVoteStream",
    "Proof",
    "Pruned rpc request throttle",
    "Qc",
    "QcNoQuorum",
    "QcRoundBeforeHardfork",
    "Received large BlocksAndTxs response. Is the node falling behind?",
    "Received partial BlocksAndTxs response",
    "Received rpc request",
    "Registered",
    "RoundCatchUp",
    "RoundQc",
    "RoundTc",
    "Rpc connection timed out",
    "Rpc requester request",
    "Rpc requester response",
    "Rpc store size stats",
    "RpcBadResponse",
    "RpcFailed",
    "RpcNoPeerResponse",
    "RpcNotFound",
    "RpcPeer",
    "RpcRequest",
    "RpcRequestsRegistered",
    "RpcRequestsSent",
    "RpcResponse",
    "SignableContentVerifySignature",
    "Signed",
    "SignerNotValidator",
    "Size stats",
    "Tc",
    "TcBadQc",
    "TcNoQuorum",
    "Timeout",
    "TimeoutBadQc",
    "TriggerTimeout",
    "Tx",
    "TxTooLarge",
    "TxUnexpectedBroadcaster",
    "Unexpected proposer for block",
    "ValidatorIPMismatch",
    "VerifyQcSignature",
    "VerifyTcSignature",
    "WallClockBlockGap",
    "add_rpc_tx",
    "add_tx",
    "added",
    "all branches are disabled and there is no else branch",
    "ask_peer",
    "async_loadp",
    "block hashes",
    "block_hash",
    "block_hash_to_signed_block",
    "block_round",
    "blocks",
    "broadcast",
    "certified_hashes",
    "certified_parent_round",
    "check_computed_ips",
    "child",
    "commit_proof",
    "committed",
    "committed block sizes",
    "committed_round",
    "committed_tx_hashes",
    "connecting_new_ip_copy_node_ips",
    "consensus",
    "consensus external tx",
    "consensus forward external tx",
    "consensus network",
    "consensus replay input",
    "consensus replay output",
    "consensus rpc",
    "consensus rpc store",
    "consensus_handle_rpc",
    "consensus_override_fraction",
    "consensus_rpc",
    "consensus_tx_broadcaster",
    "consensus_validator_non_tx_bytes",
    "consensus_validator_tx_bytes",
    "content",
    "core::option::Option<alloc::sync::Arc<alloc::vec::Vec<(l1::node_types::abci_block::ConsensusTxHash, node::consensus::tx::Tx)>>>",
    "core::option::Option<node::consensus::heartbeat::HeartbeatSnapshot>",
    "core::option::Option<node::consensus::rpc::RpcResponse>",
    "core::option::Option<node::consensus::types::Qc>",
    "destination",
    "dropping blocks",
    "dropping txs",
    "dry_run",
    "err",
    "evicting displaced block",
    "execution state",
    "external_tx",
    "external_tx_forwarder",
    "external_tx_recver",
    "firewall_filtered_check_is_blocked",
    "firewall_filtered_get_fln",
    "firewall_ips_maybe_update",
    "forward_external_txs",
    "forwarded in msg",
    "grandchild_qc",
    "handle_blocks_and_txs",
    "hard_validators",
    "heartbeat_ack",
    "heartbeat_jailing_config",
    "heartbeat_validator",
    "high_qc",
    "high_qc_round",
    "higher_qc",
    "in",
    "in_msg forwarder",
    "insert",
    "internal error: entered unreachable code: failed to match bind",
    "iterator provided to select_ok was empty",
    "jailed validators",
    "jailed_validators",
    "known",
    "known_block",
    "last_commit_round",
    "last_vote_round",
    "latency_ema_jail_threshold",
    "make_rpc_request_get_node_ip",
    "mempool",
    "msg",
    "new_block",
    "next_proposer",
    "node_ip_updater",
    "node_ips",
    "not implemented",
    "ok",
    "out",
    "prev_round",
    "proof",
    "proof_len",
    "proposable_txs",
    "qc",
    "reason",
    "register_block",
    "remove_inactive_validators",
    "request",
    "round",
    "round advance",
    "round_to_jailed_validators",
    "rpc update",
    "rpc_client_get_peers",
    "rpc_clone_main_validators",
    "rpc_failed",
    "rpc_requests",
    "send consensus rpc resp",
    "send_to_destination",
    "sender",
    "server_is_node_ip",
    "server_listen_get_node_ip",
    "signature",
    "signatures",
    "signed_block",
    "signers",
    "stakes",
    "status",
    "store_block unknown tx hashes",
    "suspect",
    "tc",
    "tx hashes",
    "tx_hash",
    "tx_hash_to_seq_num insert",
    "tx_hash_to_seq_num remove",
    "tx_hash_to_tx",
    "tx_hashes",
    "txs",
    "txs_len",
    "unprocessed_validator_to_ip",
    "unproposable_txs",
    "update_computed_ips",
    "validator",
    "validator_latency_ema",
    "validator_to_attested_round",
    "vote",
    "}",
];

// ============================================================================
// 4. LLVM relative switch jump tables (9 distinct patterns)
// ============================================================================

#[inline(never)]
fn arm_op(acc: &mut u64, k: u64) {
    *acc = acc.wrapping_mul(6364136223846793005).wrapping_add(k);
}

// Pattern 00: len=4, distinct=4, matches ['0x604364', '0x604374', '0x604384', '0x60bee8', '0x60bef8', '0x60bf08', '0x60bf18', '0x60bf28', '0x60bf38', '0x60bf48', '0x60bf58', '0x60bf68', '0x60bf78', '0x61610c', '0x61611c', '0x9180e8', '0x91929c', '0x9192ac', '0x9192bc', '0x923ea4', '0x9359fc', '0x9386d8', '0x9386e8', '0x9386f8', '0x938708', '0x938718', '0x938740', '0x938750', '0x938760', '0x938770', '0x938780', '0x9398b0', '0x9398c0', '0x9398d0', '0x9398f4', '0x939904', '0x939914', '0x939938', '0x939948', '0x939958', '0x939968', '0x939978', '0x9399ac', '0x9399bc', '0x9399cc', '0x9399dc', '0x9399ec', '0x9399fc']
#[inline(never)]
pub fn jt_p00_n4_d4(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 1001); arm_op(acc, 1003); f(acc, 1002); }
        1 => { arm_op(acc, 1008); f(acc, 1010); arm_op(acc, 1011); }
        2 => { f(acc, 1015); f(acc, 1017); arm_op(acc, 1017); }
        3 => { f(acc, 1022); arm_op(acc, 1024); f(acc, 1023); }
        _ => {}
    }
}

// Pattern 01: len=5, distinct=5, matches ['0x91811c', '0x935c44', '0x935c58', '0x9398e0', '0x939924']
#[inline(never)]
pub fn jt_p01_n5_d5(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 2001); arm_op(acc, 2003); f(acc, 2002); }
        1 => { arm_op(acc, 2008); f(acc, 2010); arm_op(acc, 2011); }
        2 => { f(acc, 2015); f(acc, 2017); arm_op(acc, 2017); }
        3 => { f(acc, 2022); arm_op(acc, 2024); f(acc, 2023); }
        4 => { arm_op(acc, 2029); f(acc, 2031); arm_op(acc, 2032); }
        _ => {}
    }
}

// Pattern 02: len=6, distinct=6, matches ['0x9359e4', '0x938728']
#[inline(never)]
pub fn jt_p02_n6_d6(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 3001); arm_op(acc, 3003); f(acc, 3002); }
        1 => { arm_op(acc, 3008); f(acc, 3010); arm_op(acc, 3011); }
        2 => { f(acc, 3015); f(acc, 3017); arm_op(acc, 3017); }
        3 => { f(acc, 3022); arm_op(acc, 3024); f(acc, 3023); }
        4 => { arm_op(acc, 3029); f(acc, 3031); arm_op(acc, 3032); }
        5 => { f(acc, 3036); f(acc, 3038); arm_op(acc, 3038); }
        _ => {}
    }
}

// Pattern 03: len=7, distinct=7, matches ['0x61612c', '0x935a0c']
#[inline(never)]
pub fn jt_p03_n7_d7(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 4001); arm_op(acc, 4003); f(acc, 4002); }
        1 => { arm_op(acc, 4008); f(acc, 4010); arm_op(acc, 4011); }
        2 => { f(acc, 4015); f(acc, 4017); arm_op(acc, 4017); }
        3 => { f(acc, 4022); arm_op(acc, 4024); f(acc, 4023); }
        4 => { arm_op(acc, 4029); f(acc, 4031); arm_op(acc, 4032); }
        5 => { f(acc, 4036); f(acc, 4038); arm_op(acc, 4038); }
        6 => { f(acc, 4043); arm_op(acc, 4045); f(acc, 4044); }
        _ => {}
    }
}

// Pattern 04: len=9, distinct=5, matches ['0x935a4c', '0x935a70']
#[inline(never)]
pub fn jt_p04_n9_d5(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 | 1 | 2 | 4 | 6 => { f(acc, 5001); arm_op(acc, 5003); f(acc, 5002); }
        3 => { arm_op(acc, 5008); f(acc, 5010); arm_op(acc, 5011); }
        5 => { f(acc, 5015); f(acc, 5017); arm_op(acc, 5017); }
        7 => { f(acc, 5022); arm_op(acc, 5024); f(acc, 5023); }
        8 => { arm_op(acc, 5029); f(acc, 5031); arm_op(acc, 5032); }
        _ => {}
    }
}

// Pattern 05: len=9, distinct=6, matches ['0x5ea6cc', '0x5ea6f0']
#[inline(never)]
pub fn jt_p05_n9_d6(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 6001); arm_op(acc, 6003); f(acc, 6002); }
        1 | 8 => { arm_op(acc, 6008); f(acc, 6010); arm_op(acc, 6011); }
        2 | 3 | 4 => { f(acc, 6015); f(acc, 6017); arm_op(acc, 6017); }
        5 => { f(acc, 6022); arm_op(acc, 6024); f(acc, 6023); }
        6 => { arm_op(acc, 6029); f(acc, 6031); arm_op(acc, 6032); }
        7 => { f(acc, 6036); f(acc, 6038); arm_op(acc, 6038); }
        _ => {}
    }
}

// Pattern 06: len=9, distinct=9, matches ['0x60bec4', '0x6160e8', '0x923e80', '0x935a28', '0x935ca0', '0x937a20', '0x939988']
#[inline(never)]
pub fn jt_p06_n9_d9(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 7001); arm_op(acc, 7003); f(acc, 7002); }
        1 => { arm_op(acc, 7008); f(acc, 7010); arm_op(acc, 7011); }
        2 => { f(acc, 7015); f(acc, 7017); arm_op(acc, 7017); }
        3 => { f(acc, 7022); arm_op(acc, 7024); f(acc, 7023); }
        4 => { arm_op(acc, 7029); f(acc, 7031); arm_op(acc, 7032); }
        5 => { f(acc, 7036); f(acc, 7038); arm_op(acc, 7038); }
        6 => { f(acc, 7043); arm_op(acc, 7045); f(acc, 7044); }
        7 => { arm_op(acc, 7050); f(acc, 7052); arm_op(acc, 7053); }
        8 => { f(acc, 7057); f(acc, 7059); arm_op(acc, 7059); }
        _ => {}
    }
}

// Pattern 07: len=10, distinct=10, matches ['0x60433c', '0x935b5c']
#[inline(never)]
pub fn jt_p07_n10_d10(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 8001); arm_op(acc, 8003); f(acc, 8002); }
        1 => { arm_op(acc, 8008); f(acc, 8010); arm_op(acc, 8011); }
        2 => { f(acc, 8015); f(acc, 8017); arm_op(acc, 8017); }
        3 => { f(acc, 8022); arm_op(acc, 8024); f(acc, 8023); }
        4 => { arm_op(acc, 8029); f(acc, 8031); arm_op(acc, 8032); }
        5 => { f(acc, 8036); f(acc, 8038); arm_op(acc, 8038); }
        6 => { f(acc, 8043); arm_op(acc, 8045); f(acc, 8044); }
        7 => { arm_op(acc, 8050); f(acc, 8052); arm_op(acc, 8053); }
        8 => { f(acc, 8057); f(acc, 8059); arm_op(acc, 8059); }
        9 => { f(acc, 8064); arm_op(acc, 8066); f(acc, 8065); }
        _ => {}
    }
}

// Pattern 08: len=46, distinct=46, matches ['0x5f0c44', '0x939740']
#[inline(never)]
pub fn jt_p08_n46_d46(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 9001); arm_op(acc, 9003); f(acc, 9002); }
        1 => { arm_op(acc, 9008); f(acc, 9010); arm_op(acc, 9011); }
        2 => { f(acc, 9015); f(acc, 9017); arm_op(acc, 9017); }
        3 => { f(acc, 9022); arm_op(acc, 9024); f(acc, 9023); }
        4 => { arm_op(acc, 9029); f(acc, 9031); arm_op(acc, 9032); }
        5 => { f(acc, 9036); f(acc, 9038); arm_op(acc, 9038); }
        6 => { f(acc, 9043); arm_op(acc, 9045); f(acc, 9044); }
        7 => { arm_op(acc, 9050); f(acc, 9052); arm_op(acc, 9053); }
        8 => { f(acc, 9057); f(acc, 9059); arm_op(acc, 9059); }
        9 => { f(acc, 9064); arm_op(acc, 9066); f(acc, 9065); }
        10 => { arm_op(acc, 9071); f(acc, 9073); arm_op(acc, 9074); }
        11 => { f(acc, 9078); f(acc, 9080); arm_op(acc, 9080); }
        12 => { f(acc, 9085); arm_op(acc, 9087); f(acc, 9086); }
        13 => { arm_op(acc, 9092); f(acc, 9094); arm_op(acc, 9095); }
        14 => { f(acc, 9099); f(acc, 9101); arm_op(acc, 9101); }
        15 => { f(acc, 9106); arm_op(acc, 9108); f(acc, 9107); }
        16 => { arm_op(acc, 9113); f(acc, 9115); arm_op(acc, 9116); }
        17 => { f(acc, 9120); f(acc, 9122); arm_op(acc, 9122); }
        18 => { f(acc, 9127); arm_op(acc, 9129); f(acc, 9128); }
        19 => { arm_op(acc, 9134); f(acc, 9136); arm_op(acc, 9137); }
        20 => { f(acc, 9141); f(acc, 9143); arm_op(acc, 9143); }
        21 => { f(acc, 9148); arm_op(acc, 9150); f(acc, 9149); }
        22 => { arm_op(acc, 9155); f(acc, 9157); arm_op(acc, 9158); }
        23 => { f(acc, 9162); f(acc, 9164); arm_op(acc, 9164); }
        24 => { f(acc, 9169); arm_op(acc, 9171); f(acc, 9170); }
        25 => { arm_op(acc, 9176); f(acc, 9178); arm_op(acc, 9179); }
        26 => { f(acc, 9183); f(acc, 9185); arm_op(acc, 9185); }
        27 => { f(acc, 9190); arm_op(acc, 9192); f(acc, 9191); }
        28 => { arm_op(acc, 9197); f(acc, 9199); arm_op(acc, 9200); }
        29 => { f(acc, 9204); f(acc, 9206); arm_op(acc, 9206); }
        30 => { f(acc, 9211); arm_op(acc, 9213); f(acc, 9212); }
        31 => { arm_op(acc, 9218); f(acc, 9220); arm_op(acc, 9221); }
        32 => { f(acc, 9225); f(acc, 9227); arm_op(acc, 9227); }
        33 => { f(acc, 9232); arm_op(acc, 9234); f(acc, 9233); }
        34 => { arm_op(acc, 9239); f(acc, 9241); arm_op(acc, 9242); }
        35 => { f(acc, 9246); f(acc, 9248); arm_op(acc, 9248); }
        36 => { f(acc, 9253); arm_op(acc, 9255); f(acc, 9254); }
        37 => { arm_op(acc, 9260); f(acc, 9262); arm_op(acc, 9263); }
        38 => { f(acc, 9267); f(acc, 9269); arm_op(acc, 9269); }
        39 => { f(acc, 9274); arm_op(acc, 9276); f(acc, 9275); }
        40 => { arm_op(acc, 9281); f(acc, 9283); arm_op(acc, 9284); }
        41 => { f(acc, 9288); f(acc, 9290); arm_op(acc, 9290); }
        42 => { f(acc, 9295); arm_op(acc, 9297); f(acc, 9296); }
        43 => { arm_op(acc, 9302); f(acc, 9304); arm_op(acc, 9305); }
        44 => { f(acc, 9309); f(acc, 9311); arm_op(acc, 9311); }
        45 => { f(acc, 9316); arm_op(acc, 9318); f(acc, 9317); }
        _ => {}
    }
}

// ============================================================================
// 5. .data.rel.ro registrable objects
// ============================================================================

// 5a. &'static str fat pointers (16 B each: len 19 and len 24)
pub static STR_SLICE_19: &'static str = "CONFIGURATION ERROR";
pub static STR_SLICE_24: &'static str = "heartbeat_jailing_config";

// 5b. Empty hashbrown RawTable (32 B: 0x64b6f18 covering 0x64b6f18 & 0x64b6f28)
static EMPTY_CTRL_GROUP: [u8; 16] = [0xff; 16];
#[repr(C)]
pub struct EmptyRawTableShape {
    pub ctrl: &'static [u8; 16],
    pub bucket_mask: usize,
    pub growth_left: usize,
    pub items: usize,
}
pub static EMPTY_RAW_TABLE: EmptyRawTableShape = EmptyRawTableShape {
    ctrl: &EMPTY_CTRL_GROUP,
    bucket_mask: 0,
    growth_left: 0,
    items: 0,
};

// 5c. tokio::runtime::task::Vtable shape (80 B: 0x64ba480)
#[repr(C)]
pub struct TaskVtable80 {
    pub poll: fn(),
    pub schedule: fn(),
    pub dealloc: fn(),
    pub try_read_output: fn(),
    pub drop_join_handle_slow: fn(),
    pub drop_abort_handle: fn(),
    pub shutdown: fn(),
    pub trailer_offset: usize,
    pub scheduler_offset: usize,
    pub id_offset: usize,
}
#[inline(never)] fn tv_0() {}
#[inline(never)] fn tv_1() {}
#[inline(never)] fn tv_2() {}
#[inline(never)] fn tv_3() {}
#[inline(never)] fn tv_4() {}
#[inline(never)] fn tv_5() {}
#[inline(never)] fn tv_6() {}
pub static TASK_VTABLE_80: TaskVtable80 = TaskVtable80 {
    poll: tv_0,
    schedule: tv_1,
    dealloc: tv_2,
    try_read_output: tv_3,
    drop_join_handle_slow: tv_4,
    drop_abort_handle: tv_5,
    shutdown: tv_6,
    trailer_offset: 0x60,
    scheduler_offset: 0x20,
    id_offset: 0x30,
};

// 5d. dyn Trait vtables (15 distinct shapes)
pub trait OneMethod { fn invoke(&self) -> usize; }
pub trait TwoMethods { fn m0(&self) -> usize; fn m1(&self) -> usize; }

#[derive(Copy, Clone)] pub struct CopyS16A8(pub [u64; 2]);
#[derive(Copy, Clone)] pub struct CopyS32A1(pub [u8; 32]);
#[derive(Copy, Clone)] pub struct CopyS72A8(pub [u64; 9]);
#[derive(Copy, Clone)] pub struct CopyS8A8(pub [u64; 1]);
pub struct DropS104A8 { pub pad: [u64; 10], pub buf: Vec<u8> }
pub struct DropS136A8 { pub pad: [u64; 14], pub buf: Vec<u8> }
pub struct DropS144A8 { pub pad: [u64; 15], pub buf: Vec<u8> }
pub struct DropS152A8 { pub pad: [u64; 16], pub buf: Vec<u8> }
pub struct DropS24A8 { pub buf: Vec<u8> }
pub struct DropS264A8 { pub pad: [u64; 30], pub buf: Vec<u8> }
pub struct DropS320A8 { pub pad: [u64; 37], pub buf: Vec<u8> }
pub struct DropS376A8 { pub pad: [u64; 44], pub buf: Vec<u8> }
pub struct DropS72A8 { pub pad: [u64; 6], pub buf: Vec<u8> }
pub struct DropS8A8(pub Box<u8>);

impl OneMethod for CopyS16A8 { #[inline(never)] fn invoke(&self) -> usize { self.0[0] as usize } }
impl OneMethod for CopyS32A1 { #[inline(never)] fn invoke(&self) -> usize { self.0[0] as usize } }
impl OneMethod for CopyS72A8 { #[inline(never)] fn invoke(&self) -> usize { self.0[0] as usize } }
impl OneMethod for CopyS8A8 { #[inline(never)] fn invoke(&self) -> usize { self.0[0] as usize } }
impl OneMethod for DropS104A8 { #[inline(never)] fn invoke(&self) -> usize { self.buf.len() } }
impl OneMethod for DropS136A8 { #[inline(never)] fn invoke(&self) -> usize { self.buf.len() } }
impl OneMethod for DropS144A8 { #[inline(never)] fn invoke(&self) -> usize { self.buf.len() } }
impl OneMethod for DropS152A8 { #[inline(never)] fn invoke(&self) -> usize { self.buf.len() } }
impl OneMethod for DropS24A8 { #[inline(never)] fn invoke(&self) -> usize { self.buf.len() } }
impl OneMethod for DropS264A8 { #[inline(never)] fn invoke(&self) -> usize { self.buf.len() } }
impl OneMethod for DropS320A8 { #[inline(never)] fn invoke(&self) -> usize { self.buf.len() } }
impl OneMethod for DropS376A8 { #[inline(never)] fn invoke(&self) -> usize { self.buf.len() } }
impl OneMethod for DropS72A8 { #[inline(never)] fn invoke(&self) -> usize { self.buf.len() } }
impl OneMethod for DropS8A8 { #[inline(never)] fn invoke(&self) -> usize { *self.0 as usize } }
impl TwoMethods for CopyS8A8 {
    #[inline(never)] fn m0(&self) -> usize { self.0[0] as usize }
    #[inline(never)] fn m1(&self) -> usize { (self.0[0] as usize).wrapping_add(1) }
}

const _: () = assert!(core::mem::size_of::<CopyS16A8>() == 16 && core::mem::align_of::<CopyS16A8>() == 8);
const _: () = assert!(core::mem::size_of::<CopyS32A1>() == 32 && core::mem::align_of::<CopyS32A1>() == 1);
const _: () = assert!(core::mem::size_of::<CopyS72A8>() == 72 && core::mem::align_of::<CopyS72A8>() == 8);
const _: () = assert!(core::mem::size_of::<CopyS8A8>() == 8 && core::mem::align_of::<CopyS8A8>() == 8);
const _: () = assert!(core::mem::size_of::<DropS104A8>() == 104 && core::mem::align_of::<DropS104A8>() == 8);
const _: () = assert!(core::mem::size_of::<DropS136A8>() == 136 && core::mem::align_of::<DropS136A8>() == 8);
const _: () = assert!(core::mem::size_of::<DropS144A8>() == 144 && core::mem::align_of::<DropS144A8>() == 8);
const _: () = assert!(core::mem::size_of::<DropS152A8>() == 152 && core::mem::align_of::<DropS152A8>() == 8);
const _: () = assert!(core::mem::size_of::<DropS24A8>() == 24 && core::mem::align_of::<DropS24A8>() == 8);
const _: () = assert!(core::mem::size_of::<DropS264A8>() == 264 && core::mem::align_of::<DropS264A8>() == 8);
const _: () = assert!(core::mem::size_of::<DropS320A8>() == 320 && core::mem::align_of::<DropS320A8>() == 8);
const _: () = assert!(core::mem::size_of::<DropS376A8>() == 376 && core::mem::align_of::<DropS376A8>() == 8);
const _: () = assert!(core::mem::size_of::<DropS72A8>() == 72 && core::mem::align_of::<DropS72A8>() == 8);
const _: () = assert!(core::mem::size_of::<DropS8A8>() == 8 && core::mem::align_of::<DropS8A8>() == 8);

#[inline(never)] pub fn unsize_vt1_d0_s16_a8(x: &CopyS16A8) -> &dyn OneMethod { x }
#[inline(never)] pub fn unsize_vt1_d0_s32_a1(x: &CopyS32A1) -> &dyn OneMethod { x }
#[inline(never)] pub fn unsize_vt1_d0_s72_a8(x: &CopyS72A8) -> &dyn OneMethod { x }
#[inline(never)] pub fn unsize_vt1_d0_s8_a8(x: &CopyS8A8) -> &dyn OneMethod { x }
#[inline(never)] pub fn unsize_vt1_d1_s104_a8(x: &DropS104A8) -> &dyn OneMethod { x }
#[inline(never)] pub fn unsize_vt1_d1_s136_a8(x: &DropS136A8) -> &dyn OneMethod { x }
#[inline(never)] pub fn unsize_vt1_d1_s144_a8(x: &DropS144A8) -> &dyn OneMethod { x }
#[inline(never)] pub fn unsize_vt1_d1_s152_a8(x: &DropS152A8) -> &dyn OneMethod { x }
#[inline(never)] pub fn unsize_vt1_d1_s24_a8(x: &DropS24A8) -> &dyn OneMethod { x }
#[inline(never)] pub fn unsize_vt1_d1_s264_a8(x: &DropS264A8) -> &dyn OneMethod { x }
#[inline(never)] pub fn unsize_vt1_d1_s320_a8(x: &DropS320A8) -> &dyn OneMethod { x }
#[inline(never)] pub fn unsize_vt1_d1_s376_a8(x: &DropS376A8) -> &dyn OneMethod { x }
#[inline(never)] pub fn unsize_vt1_d1_s72_a8(x: &DropS72A8) -> &dyn OneMethod { x }
#[inline(never)] pub fn unsize_vt1_d1_s8_a8(x: &DropS8A8) -> &dyn OneMethod { x }
#[inline(never)] pub fn unsize_vt2_d0_s8_a8(x: &CopyS8A8) -> &dyn TwoMethods { x }

// ============================================================================
// 6. .data registrable object (624 B std::sync::LazyLock<[u8; 616]>: 0x64fdd20)
// ============================================================================

#[inline(never)]
fn init_lazy_616() -> [u8; 616] {
    [0u8; 616]
}
pub static LAZY_LOCK_624: LazyLock<[u8; 616]> = LazyLock::new(init_lazy_616);

// ============================================================================
// 7. Rule-4 pointer-only .data.rel.ro shapes (audited in records.json, excluded from shard)
// ============================================================================

thread_local! {
    pub static RANDOM_STATE_SEED: Cell<(u64, u64)> = const { Cell::new((0, 0)) };
}
#[inline(never)] pub fn read_local_key_seed() -> (u64, u64) { RANDOM_STATE_SEED.with(|c| c.get()) }
pub static LOCAL_KEY_INNER: fn() -> (u64, u64) = read_local_key_seed;

static PTR_ANCHOR: u8 = 0x41;
pub static STR_PTR_TABLE_12: [&'static u8; 12] = [&PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR];

#[inline(never)]
pub fn touch_all() -> usize {
    let mut acc = 0u64;
    let mut s = String::new();
    let _ = fmt_01(&1, &1, &1, &1, &mut s);
    let _ = fmt_02(&1, &1, &mut s);
    let _ = fmt_03(&1, &1, &1, &mut s);
    let _ = fmt_04(&1, &mut s);
    let _ = fmt_05(&1, &mut s);
    let _ = fmt_06(&1, &1, &mut s);
    let _ = fmt_07(&1, &1, &1, &1, &1, &1, &mut s);
    let _ = fmt_08(&1, &1, &1, &mut s);
    let _ = fmt_09(&1, &1, &1, &1, &1, &1, &mut s);
    let _ = fmt_10(&1, &1, &1, &1, &1, &1, &1, &mut s);
    let _ = fmt_11(&1, &1, &mut s);
    let _ = fmt_12(&1, &mut s);
    let _ = fmt_13(&1, &1, &1, &mut s);
    let _ = fmt_14(&1, &mut s);
    let _ = fmt_15(&1, &1, &mut s);
    let _ = fmt_16(&1, &mut s);
    let _ = fmt_17(&1, &mut s);
    let _ = fmt_18(&1, &1, &1, &mut s);
    let _ = fmt_19(&1, &mut s);
    let _ = fmt_20(&1, &1, &mut s);
    let _ = fmt_21(&1, &1, &mut s);
    let _ = fmt_22(&1, &1, &mut s);
    let _ = fmt_23(&1, &1, &1, &mut s);
    let _ = fmt_24(&1, &mut s);
    let _ = fmt_25(&1, &mut s);
    let _ = fmt_26(&1, &mut s);
    let _ = fmt_27(&1, &1, &1, &1, &mut s);
    let _ = fmt_28(&1, &mut s);
    let _ = fmt_29(&1, &mut s);
    let _ = fmt_30(&1, &mut s);
    let _ = fmt_31(&1, &1, &mut s);
    let _ = fmt_32(&1, &mut s);
    let _ = fmt_33(&1, &1, &mut s);
    acc = acc
        .wrapping_add(RPC_RS_CSTR.to_bytes().len() as u64)
        .wrapping_add(F64_PAIR_0_0_9[1].to_bits())
        .wrapping_add(F64_ONE_MINUS_0_9.to_bits())
        .wrapping_add(F64_3_5.to_bits())
        .wrapping_add(F64_0_7.to_bits())
        .wrapping_add(F64_0_3.to_bits())
        .wrapping_add(F64_900_0.to_bits())
        .wrapping_add(F64_0_005.to_bits())
        .wrapping_add(U64_TABLE_7[3])
        .wrapping_add(NAIVE_DATETIME_UNIX_EPOCH[0] as u64)
        .wrapping_add(RODATA_STRINGS.len() as u64)
        .wrapping_add(STR_SLICE_19.len() as u64)
        .wrapping_add(STR_SLICE_24.len() as u64)
        .wrapping_add(EMPTY_RAW_TABLE.ctrl[0] as u64)
        .wrapping_add(TASK_VTABLE_80.trailer_offset as u64)
        .wrapping_add(LAZY_LOCK_624[0] as u64)
        .wrapping_add((LOCAL_KEY_INNER)().0)
        .wrapping_add(*STR_PTR_TABLE_12[0] as u64);
    let _: Arguments<'_> = format_args!("{acc}");
    acc as usize
}
