//! Node #115 46-variant consensus `Error` serializer (`0x5a758f0..0x5a77000`, `5,904 B`).
//!
//! Direct static and offline-emulated analysis of Linux x86-64 node #115
//! (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) proves
//! that the `5,904 B` serializer listed in issue `#3926` ("`Msg` serializer
//! `0x5a758f0`") is `<consensus::Error as serde::Serialize>::serialize`
//! instantiated for `serde_json::value::ser::Serializer` (`preserve_order`,
//! `IndexMap<String, Value>`), NOT a MessagePack encoder and NOT consensus
//! `Msg`:
//!
//! - Jump table at `0x9397f8` has `46` signed `i32` entries (`tags 0..=45`),
//!   matching the 46-variant consensus `Error` enum (`"Error"` at `0x93a108`).
//! - 20 unit variants serialize to `ErrorJsonValue::String(variant_name)`.
//! - 13 newtype variants call `Serializer::serialize_newtype_variant`
//!   (`0x51041f0`, `0x5104c10`, `0x51051b0`, `0x5105500`, `0x5105bd0`,
//!   `0x51064f0`, `0x5106740`), producing a single-entry JSON object
//!   `{ variant_name: payload }`.
//! - 13 struct variants build `SerializeStructVariant`, call
//!   `SerializeStructVariant::serialize_field` (`0x4feaa00`, `0x4feade0`,
//!   `0x4feafc0`, `0x4feb340`, `0x4feb500`, `0x4feb630`, `0x4feb760`,
//!   `0x4feb940`) in declaration order, and finish via
//!   `SerializeStructVariant::end` (`0x5c55230`), producing
//!   `{ variant_name: { field1: val1, ... } }` with exact field insertion order.
//!
//! Two details established directly by `0x5a758f0` refine earlier layout
//! inferences (`RE-012-node115-gossip-error-ownership/error.rs`):
//! - Tag `12` (`BlockTcQcRound`) is a struct variant `{ qc_round: u64 }`
//!   (`0x459b78` `"qc_round"`, `0x4feb500`), not a tuple variant.
//! - Tag `34` (`ValidatorIPMismatch`) serializes `node_ip` as the one-variant
//!   enum `ConsensusNodeIp::Ip([u8; 4])` (`{"Ip":"a.b.c.d"}`, `0x4feb340` ->
//!   `0x51064f0`), whereas tag `33` (`NodeMsgDeserialize`) serializes a bare
//!   IPv4 address (`{"NodeMsgDeserialize":"a.b.c.d"}`, `0x51064f0`).
//!
//! Backed by `research/work-items/RE-008-i3926-msg-serializer-emulation-115`.

use crate::round_progression::Address;

/// Total number of enum variants handled by the `0x9397f8` jump table (`0..=45`).
pub const CONSENSUS_ERROR_VARIANT_COUNT: usize = 46;

/// Lowercase hex digit lookup table matching `.rodata` `0x455d40` used by
/// `impl_serde::serialize::to_hex` (`0x2eabb50`).
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Node #115 consensus `Hardfork` struct serialized by `0x4d522c0` (`354 B`):
/// `{"version": u64, "round": u64}` (`0x916940` `"version"`, `0x9160ff` `"round"`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConsensusHardfork {
    pub version: u64,
    pub round: u64,
}

impl ConsensusHardfork {
    /// Serializes `Hardfork` matching `0x4d522c0` (`version` then `round`).
    pub fn to_json_value(&self) -> ErrorJsonValue {
        ErrorJsonValue::Object(vec![
            ("version".to_owned(), ErrorJsonValue::U64(self.version)),
            ("round".to_owned(), ErrorJsonValue::U64(self.round)),
        ])
    }
}

/// One-variant node IP wrapper enum serialized by `0x4feb340` / `0x4feb760`:
/// `{"Ip": "a.b.c.d"}` (`"Ip"` at `0x93a200`, `Ipv4Addr` via `0x51064f0` -> `0x50a2410`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsensusNodeIp {
    Ip([u8; 4]),
}

impl ConsensusNodeIp {
    /// Serializes `NodeIp` matching `0x4feb340` (`{"Ip": "a.b.c.d"}`).
    pub fn to_json_value(&self) -> ErrorJsonValue {
        match *self {
            Self::Ip(octets) => ErrorJsonValue::Object(vec![(
                "Ip".to_owned(),
                ErrorJsonValue::String(format_ipv4(octets)),
            )]),
        }
    }
}

/// Pure-Rust representation of the `serde_json::Value` subset produced by
/// `#115` `0x5a758f0` (`preserve_order` / `IndexMap<String, Value>`).
///
/// Object entries are stored in exact insertion order, preserving the key order
/// produced by `#115` (vendored `z_vendor/serde_json` with `preserve_order`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ErrorJsonValue {
    /// `serde_json::Value::Null` (tag `0x8000000000000000`, e.g. `expected_ip: None`).
    Null,
    /// `serde_json::Value::Number(PosInt(u64))` (tag `0x8000000000000002`).
    U64(u64),
    /// `serde_json::Value::String(String)` (tag `0x8000000000000003`).
    String(String),
    /// `serde_json::Value::Object(IndexMap<String, Value>)` (niche-tagged `< 0x8000000000000000`).
    Object(Vec<(String, ErrorJsonValue)>),
}

impl ErrorJsonValue {
    /// Formats this value as compact canonical JSON matching `serde_json::to_string`.
    pub fn to_json_string(&self) -> String {
        let mut out = String::new();
        self.write_json(&mut out);
        out
    }

    fn write_json(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::U64(n) => {
                use std::fmt::Write as _;
                let _ = write!(out, "{n}");
            }
            Self::String(s) => write_json_escaped_str(out, s),
            Self::Object(entries) => {
                out.push('{');
                for (idx, (k, v)) in entries.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    write_json_escaped_str(out, k);
                    out.push(':');
                    v.write_json(out);
                }
                out.push('}');
            }
        }
    }
}

/// Complete 46-variant node #115 consensus `Error` enum in exact `0x9397f8`
/// jump-table discriminant order (`0..=45`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConsensusError {
    /// Tag `0` (`0x5a75915`): struct variant `{ hardfork, expected }`.
    Hardfork {
        hardfork: ConsensusHardfork,
        expected: ConsensusHardfork,
    },
    /// Tag `1` (`0x5a76218`): unit variant.
    SignableContentVerifySignature,
    /// Tag `2` (`0x5a760a4`): unit variant.
    VerifyQcSignature,
    /// Tag `3` (`0x5a76119`): struct variant `{ block_round, last_commit_round }`.
    BadBlockRound {
        block_round: u64,
        last_commit_round: u64,
    },
    /// Tag `4` (`0x5a75ee9`): newtype variant over 32-byte block hash (`0x51051b0`).
    BlockAlreadyRegistered([u8; 32]),
    /// Tag `5` (`0x5a76368`): unit variant.
    QcRoundBeforeHardfork,
    /// Tag `6` (`0x5a764da`): unit variant.
    QcGenesisInvalid,
    /// Tag `7` (`0x5a761f5`): unit variant.
    QcNoQuorum,
    /// Tag `8` (`0x5a765b4`): unit variant.
    TcNoQuorum,
    /// Tag `9` (`0x5a76007`): unit variant.
    VerifyTcSignature,
    /// Tag `10` (`0x5a76566`): unit variant.
    TimeoutBadQc,
    /// Tag `11` (`0x5a75ea2`): unit variant.
    TcBadQc,
    /// Tag `12` (`0x5a75f4e`): struct variant `{ qc_round }`.
    BlockTcQcRound { qc_round: u64 },
    /// Tag `13` (`0x5a7640f`): struct variant `{ proposer, expected }`.
    BadBlockProposer {
        proposer: Address,
        expected: Address,
    },
    /// Tag `14` (`0x5a75d9a`): struct variant `{ heartbeat_validator, expected }`.
    BadHeartbeatAckDestination {
        heartbeat_validator: Address,
        expected: Address,
    },
    /// Tag `15` (`0x5a760c4`): unit variant.
    EmptyValidators,
    /// Tag `16` (`0x5a75c92`): struct variant `{ known_block, new_block }`.
    Equivocation {
        known_block: String,
        new_block: String,
    },
    /// Tag `17` (`0x5a762b9`): unit variant.
    RpcNotFound,
    /// Tag `18` (`0x5a7651e`): unit variant.
    RpcNoPeerResponse,
    /// Tag `19` (`0x5a76926`): newtype variant over `String` (`0x5106740`).
    RpcPeer(String),
    /// Tag `20` (`0x5a7633a`): unit variant.
    RpcBadResponse,
    /// Tag `21` (`0x5a763ba`): unit variant.
    NoClientBlocks,
    /// Tag `22` (`0x5a7677f`): struct variant `{ round, expected }`.
    ClientBlockQcRound { round: u64, expected: u64 },
    /// Tag `23` (`0x5a7698b`): struct variant `{ hash, expected }`.
    ClientBlockQcHash { hash: [u8; 32], expected: [u8; 32] },
    /// Tag `24` (`0x5a76072`): newtype variant over 32-byte tx hash (`0x5104c10`).
    ClientBlockTx([u8; 32]),
    /// Tag `25` (`0x5a76027`): unit variant.
    ClientBlockTxHashes,
    /// Tag `26` (`0x5a76c34`): unit variant.
    ClientBlockUnexpectedCommitProof,
    /// Tag `27` (`0x5a75b4e`): unit variant.
    ClientBlockMissingCommitProof,
    /// Tag `28` (`0x5a76a5a`): newtype variant over 32-byte tx hash (`0x5104c10`).
    ClientBlockMissingTx([u8; 32]),
    /// Tag `29` (`0x5a76a8c`): unit variant.
    CommitProofChildQc,
    /// Tag `30` (`0x5a76601`): unit variant.
    CommitProofGrandchildQc,
    /// Tag `31` (`0x5a76267`): unit variant.
    CommitProofConsecutive,
    /// Tag `32` (`0x5a76653`): newtype variant over `String` (`0x5106740`).
    RpcRequest(String),
    /// Tag `33` (`0x5a75e70`): newtype variant over bare `Ipv4Addr` (`0x51064f0`).
    NodeMsgDeserialize([u8; 4]),
    /// Tag `34` (`0x5a75b9d`): struct variant `{ validator, node_ip, expected_ip }`.
    ValidatorIPMismatch {
        validator: Address,
        node_ip: ConsensusNodeIp,
        expected_ip: Option<ConsensusNodeIp>,
    },
    /// Tag `35` (`0x5a75aea`): newtype variant over 32-byte tx hash (`0x5104c10`).
    AddTxDuplicate([u8; 32]),
    /// Tag `36` (`0x5a75b1c`): newtype variant over 32-byte tx hash (`0x5104c10`).
    AddTxCommitted([u8; 32]),
    /// Tag `37` (`0x5a75ab8`): newtype variant over 32-byte tx hash (`0x5104c10`).
    AddTxNotSignedAction([u8; 32]),
    /// Tag `38` (`0x5a76ad6`): struct variant `{ tx_hash, broadcaster }`
    /// (in `#115` memory `broadcaster` sits at `+1` and `tx_hash` at `+21`, but
    /// `0x5a76ad6` emits `tx_hash` first and `broadcaster` second).
    TxUnexpectedBroadcaster {
        tx_hash: [u8; 32],
        broadcaster: Address,
    },
    /// Tag `39` (`0x5a76850`): struct variant `{ tx_hash, existing_tx_hash }`.
    AddTxDuplicateBroadcasterNonce {
        tx_hash: [u8; 32],
        existing_tx_hash: [u8; 32],
    },
    /// Tag `40` (`0x5a75f1b`): newtype variant over `Round(u64)` (`0x5105bd0`).
    MissingValidatorSetRound(u64),
    /// Tag `41` (`0x5a76307`): newtype variant over 64-bit `usize` (`0x5105500`).
    BlockTooManyTxs(u64),
    /// Tag `42` (`0x5a76959`): newtype variant over 32-byte tx hash (`0x5104c10`).
    BlockDuplicateTx([u8; 32]),
    /// Tag `43` (`0x5a759e3`): struct variant `{ tx_hash, n_bytes }`
    /// (in `#115` memory `n_bytes` sits at `+8` and `tx_hash` at `+16`, but
    /// `0x5a759e3` emits `tx_hash` first and `n_bytes` second).
    TxTooLarge { tx_hash: [u8; 32], n_bytes: u64 },
    /// Tag `44` (`0x5a75d68`): newtype variant over 20-byte validator address (`0x51041f0`).
    SignerNotValidator(Address),
    /// Tag `45` (`0x5a76686`): struct variant `{ round, certified_parent_round, committed_round }`.
    CertifiedRoundsOutOfOrder {
        round: u64,
        certified_parent_round: u64,
        committed_round: u64,
    },
}

impl ConsensusError {
    /// Returns the exact 1-byte discriminant index (`0..=45`) loaded at `0x5a75902`.
    pub const fn tag(&self) -> u8 {
        match self {
            Self::Hardfork { .. } => 0,
            Self::SignableContentVerifySignature => 1,
            Self::VerifyQcSignature => 2,
            Self::BadBlockRound { .. } => 3,
            Self::BlockAlreadyRegistered(_) => 4,
            Self::QcRoundBeforeHardfork => 5,
            Self::QcGenesisInvalid => 6,
            Self::QcNoQuorum => 7,
            Self::TcNoQuorum => 8,
            Self::VerifyTcSignature => 9,
            Self::TimeoutBadQc => 10,
            Self::TcBadQc => 11,
            Self::BlockTcQcRound { .. } => 12,
            Self::BadBlockProposer { .. } => 13,
            Self::BadHeartbeatAckDestination { .. } => 14,
            Self::EmptyValidators => 15,
            Self::Equivocation { .. } => 16,
            Self::RpcNotFound => 17,
            Self::RpcNoPeerResponse => 18,
            Self::RpcPeer(_) => 19,
            Self::RpcBadResponse => 20,
            Self::NoClientBlocks => 21,
            Self::ClientBlockQcRound { .. } => 22,
            Self::ClientBlockQcHash { .. } => 23,
            Self::ClientBlockTx(_) => 24,
            Self::ClientBlockTxHashes => 25,
            Self::ClientBlockUnexpectedCommitProof => 26,
            Self::ClientBlockMissingCommitProof => 27,
            Self::ClientBlockMissingTx(_) => 28,
            Self::CommitProofChildQc => 29,
            Self::CommitProofGrandchildQc => 30,
            Self::CommitProofConsecutive => 31,
            Self::RpcRequest(_) => 32,
            Self::NodeMsgDeserialize(_) => 33,
            Self::ValidatorIPMismatch { .. } => 34,
            Self::AddTxDuplicate(_) => 35,
            Self::AddTxCommitted(_) => 36,
            Self::AddTxNotSignedAction(_) => 37,
            Self::TxUnexpectedBroadcaster { .. } => 38,
            Self::AddTxDuplicateBroadcasterNonce { .. } => 39,
            Self::MissingValidatorSetRound(_) => 40,
            Self::BlockTooManyTxs(_) => 41,
            Self::BlockDuplicateTx(_) => 42,
            Self::TxTooLarge { .. } => 43,
            Self::SignerNotValidator(_) => 44,
            Self::CertifiedRoundsOutOfOrder { .. } => 45,
        }
    }

    /// Returns the exact `#115` variant name string emitted by `0x5a758f0`.
    pub const fn variant_name(&self) -> &'static str {
        match self {
            Self::Hardfork { .. } => "Hardfork",
            Self::SignableContentVerifySignature => "SignableContentVerifySignature",
            Self::VerifyQcSignature => "VerifyQcSignature",
            Self::BadBlockRound { .. } => "BadBlockRound",
            Self::BlockAlreadyRegistered(_) => "BlockAlreadyRegistered",
            Self::QcRoundBeforeHardfork => "QcRoundBeforeHardfork",
            Self::QcGenesisInvalid => "QcGenesisInvalid",
            Self::QcNoQuorum => "QcNoQuorum",
            Self::TcNoQuorum => "TcNoQuorum",
            Self::VerifyTcSignature => "VerifyTcSignature",
            Self::TimeoutBadQc => "TimeoutBadQc",
            Self::TcBadQc => "TcBadQc",
            Self::BlockTcQcRound { .. } => "BlockTcQcRound",
            Self::BadBlockProposer { .. } => "BadBlockProposer",
            Self::BadHeartbeatAckDestination { .. } => "BadHeartbeatAckDestination",
            Self::EmptyValidators => "EmptyValidators",
            Self::Equivocation { .. } => "Equivocation",
            Self::RpcNotFound => "RpcNotFound",
            Self::RpcNoPeerResponse => "RpcNoPeerResponse",
            Self::RpcPeer(_) => "RpcPeer",
            Self::RpcBadResponse => "RpcBadResponse",
            Self::NoClientBlocks => "NoClientBlocks",
            Self::ClientBlockQcRound { .. } => "ClientBlockQcRound",
            Self::ClientBlockQcHash { .. } => "ClientBlockQcHash",
            Self::ClientBlockTx(_) => "ClientBlockTx",
            Self::ClientBlockTxHashes => "ClientBlockTxHashes",
            Self::ClientBlockUnexpectedCommitProof => "ClientBlockUnexpectedCommitProof",
            Self::ClientBlockMissingCommitProof => "ClientBlockMissingCommitProof",
            Self::ClientBlockMissingTx(_) => "ClientBlockMissingTx",
            Self::CommitProofChildQc => "CommitProofChildQc",
            Self::CommitProofGrandchildQc => "CommitProofGrandchildQc",
            Self::CommitProofConsecutive => "CommitProofConsecutive",
            Self::RpcRequest(_) => "RpcRequest",
            Self::NodeMsgDeserialize(_) => "NodeMsgDeserialize",
            Self::ValidatorIPMismatch { .. } => "ValidatorIPMismatch",
            Self::AddTxDuplicate(_) => "AddTxDuplicate",
            Self::AddTxCommitted(_) => "AddTxCommitted",
            Self::AddTxNotSignedAction(_) => "AddTxNotSignedAction",
            Self::TxUnexpectedBroadcaster { .. } => "TxUnexpectedBroadcaster",
            Self::AddTxDuplicateBroadcasterNonce { .. } => "AddTxDuplicateBroadcasterNonce",
            Self::MissingValidatorSetRound(_) => "MissingValidatorSetRound",
            Self::BlockTooManyTxs(_) => "BlockTooManyTxs",
            Self::BlockDuplicateTx(_) => "BlockDuplicateTx",
            Self::TxTooLarge { .. } => "TxTooLarge",
            Self::SignerNotValidator(_) => "SignerNotValidator",
            Self::CertifiedRoundsOutOfOrder { .. } => "CertifiedRoundsOutOfOrder",
        }
    }

    /// Serializes `self` into the exact `serde_json::Value` tree produced by
    /// node #115 `0x5a758f0..0x5a77000`.
    pub fn to_json_value(&self) -> ErrorJsonValue {
        match self {
            Self::Hardfork { hardfork, expected } => struct_variant(
                "Hardfork",
                vec![
                    ("hardfork", hardfork.to_json_value()),
                    ("expected", expected.to_json_value()),
                ],
            ),
            Self::SignableContentVerifySignature
            | Self::VerifyQcSignature
            | Self::QcRoundBeforeHardfork
            | Self::QcGenesisInvalid
            | Self::QcNoQuorum
            | Self::TcNoQuorum
            | Self::VerifyTcSignature
            | Self::TimeoutBadQc
            | Self::TcBadQc
            | Self::EmptyValidators
            | Self::RpcNotFound
            | Self::RpcNoPeerResponse
            | Self::RpcBadResponse
            | Self::NoClientBlocks
            | Self::ClientBlockTxHashes
            | Self::ClientBlockUnexpectedCommitProof
            | Self::ClientBlockMissingCommitProof
            | Self::CommitProofChildQc
            | Self::CommitProofGrandchildQc
            | Self::CommitProofConsecutive => {
                ErrorJsonValue::String(self.variant_name().to_owned())
            }
            Self::BadBlockRound {
                block_round,
                last_commit_round,
            } => struct_variant(
                "BadBlockRound",
                vec![
                    ("block_round", ErrorJsonValue::U64(*block_round)),
                    ("last_commit_round", ErrorJsonValue::U64(*last_commit_round)),
                ],
            ),
            Self::BlockAlreadyRegistered(hash) => {
                newtype_variant("BlockAlreadyRegistered", hex_value(hash))
            }
            Self::BlockTcQcRound { qc_round } => {
                struct_variant("BlockTcQcRound", vec![("qc_round", ErrorJsonValue::U64(*qc_round))])
            }
            Self::BadBlockProposer { proposer, expected } => struct_variant(
                "BadBlockProposer",
                vec![
                    ("proposer", hex_value(proposer)),
                    ("expected", hex_value(expected)),
                ],
            ),
            Self::BadHeartbeatAckDestination {
                heartbeat_validator,
                expected,
            } => struct_variant(
                "BadHeartbeatAckDestination",
                vec![
                    ("heartbeat_validator", hex_value(heartbeat_validator)),
                    ("expected", hex_value(expected)),
                ],
            ),
            Self::Equivocation {
                known_block,
                new_block,
            } => struct_variant(
                "Equivocation",
                vec![
                    ("known_block", ErrorJsonValue::String(known_block.clone())),
                    ("new_block", ErrorJsonValue::String(new_block.clone())),
                ],
            ),
            Self::RpcPeer(msg) => newtype_variant("RpcPeer", ErrorJsonValue::String(msg.clone())),
            Self::ClientBlockQcRound { round, expected } => struct_variant(
                "ClientBlockQcRound",
                vec![
                    ("round", ErrorJsonValue::U64(*round)),
                    ("expected", ErrorJsonValue::U64(*expected)),
                ],
            ),
            Self::ClientBlockQcHash { hash, expected } => struct_variant(
                "ClientBlockQcHash",
                vec![("hash", hex_value(hash)), ("expected", hex_value(expected))],
            ),
            Self::ClientBlockTx(hash) => newtype_variant("ClientBlockTx", hex_value(hash)),
            Self::ClientBlockMissingTx(hash) => {
                newtype_variant("ClientBlockMissingTx", hex_value(hash))
            }
            Self::RpcRequest(msg) => {
                newtype_variant("RpcRequest", ErrorJsonValue::String(msg.clone()))
            }
            Self::NodeMsgDeserialize(ip) => {
                newtype_variant("NodeMsgDeserialize", ErrorJsonValue::String(format_ipv4(*ip)))
            }
            Self::ValidatorIPMismatch {
                validator,
                node_ip,
                expected_ip,
            } => struct_variant(
                "ValidatorIPMismatch",
                vec![
                    ("validator", hex_value(validator)),
                    ("node_ip", node_ip.to_json_value()),
                    (
                        "expected_ip",
                        match expected_ip {
                            Some(ip) => ip.to_json_value(),
                            None => ErrorJsonValue::Null,
                        },
                    ),
                ],
            ),
            Self::AddTxDuplicate(hash) => newtype_variant("AddTxDuplicate", hex_value(hash)),
            Self::AddTxCommitted(hash) => newtype_variant("AddTxCommitted", hex_value(hash)),
            Self::AddTxNotSignedAction(hash) => {
                newtype_variant("AddTxNotSignedAction", hex_value(hash))
            }
            Self::TxUnexpectedBroadcaster {
                tx_hash,
                broadcaster,
            } => struct_variant(
                "TxUnexpectedBroadcaster",
                vec![
                    ("tx_hash", hex_value(tx_hash)),
                    ("broadcaster", hex_value(broadcaster)),
                ],
            ),
            Self::AddTxDuplicateBroadcasterNonce {
                tx_hash,
                existing_tx_hash,
            } => struct_variant(
                "AddTxDuplicateBroadcasterNonce",
                vec![
                    ("tx_hash", hex_value(tx_hash)),
                    ("existing_tx_hash", hex_value(existing_tx_hash)),
                ],
            ),
            Self::MissingValidatorSetRound(round) => {
                newtype_variant("MissingValidatorSetRound", ErrorJsonValue::U64(*round))
            }
            Self::BlockTooManyTxs(n) => {
                newtype_variant("BlockTooManyTxs", ErrorJsonValue::U64(*n))
            }
            Self::BlockDuplicateTx(hash) => newtype_variant("BlockDuplicateTx", hex_value(hash)),
            Self::TxTooLarge { tx_hash, n_bytes } => struct_variant(
                "TxTooLarge",
                vec![
                    ("tx_hash", hex_value(tx_hash)),
                    ("n_bytes", ErrorJsonValue::U64(*n_bytes)),
                ],
            ),
            Self::SignerNotValidator(addr) => {
                newtype_variant("SignerNotValidator", hex_value(addr))
            }
            Self::CertifiedRoundsOutOfOrder {
                round,
                certified_parent_round,
                committed_round,
            } => struct_variant(
                "CertifiedRoundsOutOfOrder",
                vec![
                    ("round", ErrorJsonValue::U64(*round)),
                    (
                        "certified_parent_round",
                        ErrorJsonValue::U64(*certified_parent_round),
                    ),
                    ("committed_round", ErrorJsonValue::U64(*committed_round)),
                ],
            ),
        }
    }

    /// Serializes `self` to canonical compact JSON text matching `#115` `0x5a758f0`
    /// followed by `serde_json::to_string`.
    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    /// Serializes `self` to canonical compact UTF-8 JSON bytes.
    pub fn to_json_bytes(&self) -> Vec<u8> {
        self.to_json_string().into_bytes()
    }
}

/// Convenience free function serializing a [`ConsensusError`] into [`ErrorJsonValue`].
pub fn serialize_consensus_error_value(err: &ConsensusError) -> ErrorJsonValue {
    err.to_json_value()
}

/// Convenience free function serializing a [`ConsensusError`] into compact JSON text.
pub fn serialize_consensus_error_json(err: &ConsensusError) -> String {
    err.to_json_string()
}

/// Formats fixed-width `0x`-prefixed lowercase hex matching `impl_serde::serialize::serialize_raw`
/// (`0x4e1c070`) + `to_hex` (`0x2eabb50`) with `skip_leading_zeros = false` (`r8d = 0` at `0x4e1c08c`).
pub fn format_hex_prefixed(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("0x");
    for &b in bytes {
        out.push(HEX_DIGITS[(b >> 4) as usize] as char);
        out.push(HEX_DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

/// Formats an IPv4 address as dotted decimal matching `0x50a2410` + `0x50a3340`.
pub fn format_ipv4(octets: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", octets[0], octets[1], octets[2], octets[3])
}

fn hex_value(bytes: &[u8]) -> ErrorJsonValue {
    ErrorJsonValue::String(format_hex_prefixed(bytes))
}

fn newtype_variant(variant: &str, value: ErrorJsonValue) -> ErrorJsonValue {
    ErrorJsonValue::Object(vec![(variant.to_owned(), value)])
}

fn struct_variant(variant: &str, fields: Vec<(&str, ErrorJsonValue)>) -> ErrorJsonValue {
    let inner = fields
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect();
    ErrorJsonValue::Object(vec![(variant.to_owned(), ErrorJsonValue::Object(inner))])
}

/// Writes a JSON string literal with exact `serde_json` / RFC 8259 escaping.
fn write_json_escaped_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let b = c as u8;
                out.push_str("\\u00");
                out.push(HEX_DIGITS[(b >> 4) as usize] as char);
                out.push(HEX_DIGITS[(b & 0x0f) as usize] as char);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_and_ipv4_match_node115_formatters() {
        assert_eq!(format_hex_prefixed(&[]), "0x");
        assert_eq!(
            format_hex_prefixed(&[0u8; 20]),
            "0x0000000000000000000000000000000000000000"
        );
        assert_eq!(
            format_hex_prefixed(&[0x01, 0x23, 0xab, 0xef]),
            "0x0123abef"
        );
        assert_eq!(format_ipv4([0, 0, 0, 0]), "0.0.0.0");
        assert_eq!(format_ipv4([9, 10, 99, 100]), "9.10.99.100");
        assert_eq!(format_ipv4([255, 255, 255, 255]), "255.255.255.255");
    }

    #[test]
    fn json_string_escaping_matches_serde_json() {
        let err = ConsensusError::RpcPeer("a\"b\\c\n\r\t\u{0008}\u{000c}\u{0000}\u{001f}".into());
        assert_eq!(
            err.to_json_string(),
            r#"{"RpcPeer":"a\"b\\c\n\r\t\b\f\u0000\u001f"}"#
        );
    }

    #[test]
    fn struct_field_orders_and_node_ip_wrapping_match_0x5a758f0() {
        let block_tc = ConsensusError::BlockTcQcRound { qc_round: 42 };
        assert_eq!(block_tc.tag(), 12);
        assert_eq!(
            block_tc.to_json_string(),
            r#"{"BlockTcQcRound":{"qc_round":42}}"#
        );

        let mismatch_none = ConsensusError::ValidatorIPMismatch {
            validator: [0x11; 20],
            node_ip: ConsensusNodeIp::Ip([10, 0, 0, 1]),
            expected_ip: None,
        };
        assert_eq!(mismatch_none.tag(), 34);
        assert_eq!(
            mismatch_none.to_json_string(),
            r#"{"ValidatorIPMismatch":{"validator":"0x1111111111111111111111111111111111111111","node_ip":{"Ip":"10.0.0.1"},"expected_ip":null}}"#
        );

        let mismatch_some = ConsensusError::ValidatorIPMismatch {
            validator: [0x22; 20],
            node_ip: ConsensusNodeIp::Ip([192, 168, 1, 2]),
            expected_ip: Some(ConsensusNodeIp::Ip([127, 0, 0, 1])),
        };
        assert_eq!(
            mismatch_some.to_json_string(),
            r#"{"ValidatorIPMismatch":{"validator":"0x2222222222222222222222222222222222222222","node_ip":{"Ip":"192.168.1.2"},"expected_ip":{"Ip":"127.0.0.1"}}}"#
        );

        let bare_ip = ConsensusError::NodeMsgDeserialize([1, 2, 3, 4]);
        assert_eq!(bare_ip.tag(), 33);
        assert_eq!(bare_ip.to_json_string(), r#"{"NodeMsgDeserialize":"1.2.3.4"}"#);
    }
}
