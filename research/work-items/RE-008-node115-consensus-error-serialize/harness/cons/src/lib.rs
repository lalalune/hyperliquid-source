//! Clean-room model of the #115 derive(Serialize) body of the consensus error enum (0x5a758f0),
//! monomorphized for serde_json::value::Serializer. Variant order, variant names, field names and
//! field offsets come from #115 (0x5a758f0 and the Debug bodies 0x2e30d40 / 0x5a2c270); the
//! payload layout is the one pinned by RE-012-node115-gossip-error-ownership/error.rs with the
//! RE-008-node115-error-debug edits. Payload Serialize impls are stand-ins. Only built, never run.
use serde::Serialize;
use std::net::Ipv4Addr;

#[derive(Serialize)]
pub struct Round(pub u64);
#[derive(Serialize)]
pub struct Hardfork { pub version: u64, pub round: Round }
#[derive(Serialize)]
pub struct ConsensusTxHash(pub [u8; 32]);
#[derive(Serialize)]
pub struct BlockHash(pub [u8; 32]);
#[derive(Serialize)]
pub struct Validator(pub [u8; 20]);
#[derive(Serialize)]
pub struct Broadcaster(pub [u8; 20]);
#[derive(Serialize)]
pub enum NodeIp { Ip(Ipv4Addr) }

#[derive(Serialize)]
pub enum Error {
    Hardfork { hardfork: Hardfork, expected: Hardfork },
    SignableContentVerifySignature,
    VerifyQcSignature,
    BadBlockRound { block_round: Round, last_commit_round: Round },
    BlockAlreadyRegistered(BlockHash),
    QcRoundBeforeHardfork,
    QcGenesisInvalid,
    QcNoQuorum,
    TcNoQuorum,
    VerifyTcSignature,
    TimeoutBadQc,
    TcBadQc,
    BlockTcQcRound { qc_round: Round },
    BadBlockProposer { proposer: Validator, expected: Validator },
    BadHeartbeatAckDestination { heartbeat_validator: Validator, expected: Validator },
    EmptyValidators,
    Equivocation { known_block: String, new_block: String },
    RpcNotFound,
    RpcNoPeerResponse,
    RpcPeer(String),
    RpcBadResponse,
    NoClientBlocks,
    ClientBlockQcRound { round: Round, expected: Round },
    ClientBlockQcHash { hash: BlockHash, expected: BlockHash },
    ClientBlockTx(ConsensusTxHash),
    ClientBlockTxHashes,
    ClientBlockUnexpectedCommitProof,
    ClientBlockMissingCommitProof,
    ClientBlockMissingTx(ConsensusTxHash),
    CommitProofChildQc,
    CommitProofGrandchildQc,
    CommitProofConsecutive,
    RpcRequest(String),
    NodeMsgDeserialize(Ipv4Addr),
    ValidatorIPMismatch { validator: Validator, node_ip: NodeIp, expected_ip: Option<NodeIp> },
    AddTxDuplicate(ConsensusTxHash),
    AddTxCommitted(ConsensusTxHash),
    AddTxNotSignedAction(ConsensusTxHash),
    TxUnexpectedBroadcaster { tx_hash: ConsensusTxHash, broadcaster: Broadcaster },
    AddTxDuplicateBroadcasterNonce { tx_hash: ConsensusTxHash, existing_tx_hash: ConsensusTxHash },
    MissingValidatorSetRound(Round),
    BlockTooManyTxs(usize),
    BlockDuplicateTx(ConsensusTxHash),
    TxTooLarge { tx_hash: ConsensusTxHash, n_bytes: usize },
    SignerNotValidator(Validator),
    CertifiedRoundsOutOfOrder { round: Round, certified_parent_round: Round, committed_round: Round },
}

const _: () = assert!(std::mem::size_of::<Error>() == 72);

pub fn e(m: &Error) -> usize { serde_json::to_value(m).map(|v| v.is_object() as usize).unwrap_or(9) }

