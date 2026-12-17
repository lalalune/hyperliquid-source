//! #115 node error layout for the non-validator startup cleanup comparison.
//! The two file errors are the only Display arms used by this probe.
//! Unowned payloads model observed layouts. They are not a wire schema.
use std::{fmt, net::Ipv4Addr};

#[derive(Debug)]
pub struct Round(pub u64);
#[derive(Debug)]
pub struct Height(pub u64);
#[derive(Debug)]
pub struct Hardfork(pub u64, pub Round);
#[derive(Debug)]
pub struct ConsensusTxHash(pub [u8; 32]);
#[derive(Debug)]
pub struct BlockHash(pub [u8; 32]);
#[derive(Debug)]
pub struct Validator(pub [u8; 20]);
#[derive(Debug)]
pub struct Broadcaster(pub [u8; 20]);
#[derive(Debug)]
pub enum NodeIp {
    Ip(Ipv4Addr),
}

#[derive(Debug)]
pub enum ConsensusError {
    Hardfork {
        hardfork: Hardfork,
        expected: Hardfork,
    },
    SignableContentVerifySignature,
    VerifyQcSignature,
    BadBlockRound {
        block_round: Round,
        last_commit_round: Round,
    },
    BlockAlreadyRegistered(BlockHash),
    QcRoundBeforeHardfork,
    QcGenesisInvalid,
    QcNoQuorum,
    TcNoQuorum,
    VerifyTcSignature,
    TimeoutBadQc,
    TcBadQc,
    BlockTcQcRound(Round),
    BadBlockProposer {
        proposer: Validator,
        expected: Validator,
    },
    BadHeartbeatAckDestination {
        heartbeat_validator: Validator,
        expected: Validator,
    },
    EmptyValidators,
    Equivocation {
        known_block: String,
        new_block: String,
    },
    RpcNotFound,
    RpcNoPeerResponse,
    RpcPeer(String),
    RpcBadResponse,
    NoClientBlocks,
    ClientBlockQcRound {
        round: Round,
        expected: Round,
    },
    ClientBlockQcHash {
        hash: BlockHash,
        expected: BlockHash,
    },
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
    ValidatorIPMismatch {
        validator: Validator,
        node_ip: Ipv4Addr,
        expected_ip: Option<NodeIp>,
    },
    AddTxDuplicate(ConsensusTxHash),
    AddTxCommitted(ConsensusTxHash),
    AddTxNotSignedAction(ConsensusTxHash),
    TxUnexpectedBroadcaster {
        tx_hash: ConsensusTxHash,
        broadcaster: Broadcaster,
    },
    AddTxDuplicateBroadcasterNonce {
        tx_hash: ConsensusTxHash,
        existing_tx_hash: ConsensusTxHash,
    },
    MissingValidatorSetRound(Round),
    BlockTooManyTxs(usize),
    BlockDuplicateTx(ConsensusTxHash),
    TxTooLarge {
        tx_hash: ConsensusTxHash,
        n_bytes: usize,
    },
    SignerNotValidator(Validator),
    CertifiedRoundsOutOfOrder {
        round: Round,
        certified_parent_round: Round,
        committed_round: Round,
    },
}
#[derive(Debug)]
pub enum NodeError {
    Gossip(String),
    GossipRpc(String),
    ClientBlockParentRound(Round),
    Consensus(ConsensusError),
    QueryClientBlocks(Round, Round),
    PeerFull,
    PeerTimeout,
    PeerRateLimit,
    PeerNoQuorumL1Hash,
    PeerInconsistentGreeting,
    AbciStateDeserialize,
    NvStreamClientBlockSend,
    L1HashHeightMismatch(Height, Height),
    L1HashMismatch([u8; 32], [u8; 32]),
    AbciDigestMismatch([u8; 32], [u8; 32]),
    L1HashNoQuorum,
    EvmKvsRead(String),
    EvmKvsWrite(String),
    MissingConfigFln(String),
    InvalidConfigFln { fln: String, err: String },
    ThreadJoin,
    Chain,
}
impl fmt::Display for NodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingConfigFln(fln) => write!(f, "Missing config file: {fln}"),
            Self::InvalidConfigFln { fln, err } => write!(f, "Invalid config file ({fln}): {err}"),
            _ => Err(fmt::Error),
        }
    }
}

pub struct ArcInner(pub [u64; 4]);
impl Drop for ArcInner {
    #[inline(never)]
    fn drop(&mut self) {
        std::hint::black_box(self.0);
    }
}
