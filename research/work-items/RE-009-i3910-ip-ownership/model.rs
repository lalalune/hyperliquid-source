//! Static probe for the tag-34 formatter on Linux x86-64 #115. MIT.
//! Combines the 46 variants from RE-012-node115-gossip-error-ownership with
//! RE-008-i3911-consensus-error-display's templates. Only the selected arm
//! and adapters are under test. Payloads elsewhere are layout stand-ins.
use std::{fmt, net::Ipv4Addr};

#[derive(Debug)]
pub struct Round(pub u64);
#[derive(Debug)]
pub struct Hardfork {
    version: u64,
    round: Round,
}
#[derive(Debug)]
pub struct ConsensusTxHash(pub [u8; 32]);
#[derive(Debug)]
pub struct BlockHash(pub [u8; 32]);
#[cfg(not(flat))]
#[derive(Debug)]
pub enum NodeIp {
    Ip(Ipv4Addr),
}

#[cfg(flat)]
#[derive(Debug)]
pub struct NodeIp(pub Ipv4Addr);

#[cfg(bare)]
type Peer = Ipv4Addr;
#[cfg(not(bare))]
type Peer = NodeIp;

#[derive(Debug, thiserror::Error)]
pub enum ConsensusError {
    #[error("Hardfork mismatch hardfork={hardfork} expected={expected}")]
    Hardfork {
        hardfork: Hardfork,
        expected: Hardfork,
    },
    #[error("Failed to verify signature")]
    SignableContentVerifySignature,
    #[error("Failed to verify qc signature")]
    VerifyQcSignature,
    #[error("Bad block round {block_round} < {last_commit_round}")]
    BadBlockRound {
        block_round: Round,
        last_commit_round: Round,
    },
    #[error("Block already registered {0:?}")]
    BlockAlreadyRegistered(BlockHash),
    #[error("Qc round is before hardfork round")]
    QcRoundBeforeHardfork,
    #[error("Invalid genesis qc")]
    QcGenesisInvalid,
    #[error("Qc does not have quorum")]
    QcNoQuorum,
    #[error("Tc does not have quorum")]
    TcNoQuorum,
    #[error("Failed to verify tc signature")]
    VerifyTcSignature,
    #[error("Timeout has bad qc")]
    TimeoutBadQc,
    #[error("Tc has bad qc")]
    TcBadQc,
    #[error("Bad tc block qc round {qc_round}")]
    BlockTcQcRound { qc_round: Round },
    #[error("Bad block proposer proposer={proposer} expected={expected}")]
    BadBlockProposer {
        proposer: Validator,
        expected: Validator,
    },
    #[error("Bad heartbeat ack destination heartbeat_validator={heartbeat_validator} expected={expected}")]
    BadHeartbeatAckDestination {
        heartbeat_validator: Validator,
        expected: Validator,
    },
    #[error("Empty validators")]
    EmptyValidators,
    #[error(
        "Proposer equivocation
known_block={known_block}
new_block={new_block}"
    )]
    Equivocation {
        known_block: String,
        new_block: String,
    },
    #[error("Rpc data not found")]
    RpcNotFound,
    #[error("Rpc request failed for every peer asked")]
    RpcNoPeerResponse,
    #[error("RPC ask_peer error: {0}")]
    RpcPeer(String),
    #[error("Rpc response does not answer the request")]
    RpcBadResponse,
    #[error("No client blocks to verify")]
    NoClientBlocks,
    #[error("Client block invalid qc round round={round} expected={expected}")]
    ClientBlockQcRound { round: Round, expected: Round },
    #[error("Client block invalid qc hash hash={hash:?} expected={expected:?}")]
    ClientBlockQcHash {
        hash: BlockHash,
        expected: BlockHash,
    },
    #[error("Client block invalid tx {0:?}")]
    ClientBlockTx(ConsensusTxHash),
    #[error("Client block tx hashes do not match block")]
    ClientBlockTxHashes,
    #[error("Client block unexpected commit proof")]
    ClientBlockUnexpectedCommitProof,
    #[error("Client block missing commit proof")]
    ClientBlockMissingCommitProof,
    #[error("Client block missing tx {0:?}")]
    ClientBlockMissingTx(ConsensusTxHash),
    #[error("Commit proof block invalid child qc")]
    CommitProofChildQc,
    #[error("Commit proof block invalid grandchild qc")]
    CommitProofGrandchildQc,
    #[error("Commit proof blocks are not from consecutive rounds")]
    CommitProofConsecutive,
    #[error("RPC request error: {0}")]
    RpcRequest(String),
    #[error("Could not deserialize message from node: {0}")]
    NodeMsgDeserialize(Ipv4Addr),
    #[error("Validator and IP mismatch: {validator} {node_ip} != {expected_ip:?}")]
    ValidatorIPMismatch {
        validator: Validator,
        node_ip: Peer,
        expected_ip: Option<NodeIp>,
    },
    #[error("New tx is duplicate: {0:?}")]
    AddTxDuplicate(ConsensusTxHash),
    #[error("New tx already committed: {0:?}")]
    AddTxCommitted(ConsensusTxHash),
    #[error("New tx not signed action: {0:?}")]
    AddTxNotSignedAction(ConsensusTxHash),
    #[error("Tx unexpected broadcaster: {broadcaster:?} {tx_hash:?}")]
    TxUnexpectedBroadcaster {
        tx_hash: ConsensusTxHash,
        broadcaster: Broadcaster,
    },
    #[error("Tx duplicate broadcaster nonce: {tx_hash:?} != {existing_tx_hash:?}")]
    AddTxDuplicateBroadcasterNonce {
        tx_hash: ConsensusTxHash,
        existing_tx_hash: ConsensusTxHash,
    },
    #[error("Validator set missing at round {0}")]
    MissingValidatorSetRound(Round),
    #[error("Block has too many txs {0}")]
    BlockTooManyTxs(usize),
    #[error("Block has duplicate tx {0:?}")]
    BlockDuplicateTx(ConsensusTxHash),
    #[error("Tx too large: {tx_hash:?} n_bytes={n_bytes}")]
    TxTooLarge {
        tx_hash: ConsensusTxHash,
        n_bytes: usize,
    },
    #[error("Signer is not a validator: {0}")]
    SignerNotValidator(Validator),
    #[error("Certified rounds out of order: {round}, {certified_parent_round}, {committed_round}")]
    CertifiedRoundsOutOfOrder {
        round: Round,
        certified_parent_round: Round,
        committed_round: Round,
    },
}

use accounts::{Broadcaster, Validator};
impl fmt::Display for Round {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl fmt::Display for Hardfork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.version, self.round)
    }
}
impl fmt::Display for NodeIp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        #[cfg(not(flat))]
        match self {
            Self::Ip(ip) => write!(f, "{}", ip),
        }
        #[cfg(flat)]
        write!(f, "{}", &self.0)
    }
}
const _: () = {
    use std::mem::{align_of, needs_drop, size_of};
    assert!(size_of::<ConsensusError>() == 72 && align_of::<ConsensusError>() == 8);
    assert!(size_of::<NodeIp>() == 4 && align_of::<NodeIp>() == 1);
    assert!(size_of::<Option<NodeIp>>() == 5 && align_of::<Option<NodeIp>>() == 1);
    assert!(needs_drop::<ConsensusError>() && !needs_drop::<NodeIp>());
};

fn main() {
    use std::hint::black_box;
    black_box(<ConsensusError as fmt::Display>::fmt as *const ());
    black_box(<&ConsensusError as fmt::Debug>::fmt as *const ());
    black_box(<NodeIp as fmt::Display>::fmt as *const ());
    black_box(std::ptr::drop_in_place::<ConsensusError> as *const ());
}
// Adapted from RE-009-node115-abci-round-outcome-map/probe/alloc.rs (MIT).
// Keep the reallocation paths visible to the compiler. Object-only probe.
use std::alloc::{GlobalAlloc, Layout};

unsafe extern "C" {
    fn realloc(ptr: *mut u8, size: usize) -> *mut u8;
    fn rallocx(ptr: *mut u8, size: usize, flags: i32) -> *mut u8;
    fn malloc(size: usize) -> *mut u8;
    fn mallocx(size: usize, flags: i32) -> *mut u8;
    fn sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

struct Jemalloc;

fn flags(l: Layout) -> i32 {
    if l.align() <= 16 && l.align() <= l.size() {
        0
    } else {
        l.align().trailing_zeros() as i32
    }
}

unsafe impl GlobalAlloc for Jemalloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        match flags(l) {
            0 => unsafe { malloc(l.size()) },
            f => unsafe { mallocx(l.size(), f) },
        }
    }
    unsafe fn realloc(&self, ptr: *mut u8, old: Layout, size: usize) -> *mut u8 {
        let new = unsafe { Layout::from_size_align_unchecked(size, old.align()) };
        match flags(new) {
            0 => unsafe { realloc(ptr, size) },
            f => unsafe { rallocx(ptr, size, f) },
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { sdallocx(p, l.size(), flags(l)) }
    }
}

#[cfg_attr(not(test), global_allocator)]
#[cfg_attr(test, allow(dead_code))]
static ALLOCATOR: Jemalloc = Jemalloc;
