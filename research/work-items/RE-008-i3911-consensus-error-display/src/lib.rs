//! Clean-room probe for #115 0x5aa86a0..0x5aa9041: Display of the 46-variant consensus error.
//! Messages, field offsets and formatter callees decoded from #115 (see offline.log).
//! Field types are stand-ins with the observed size and alignment.
use std::fmt;
use std::net::Ipv4Addr;

#[derive(Debug)]
pub struct Hardfork { pub version: u64, pub round: u64 }
impl fmt::Display for Hardfork {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { write!(f, "{}.{}", self.version, self.round) }
}
#[derive(Debug)]
pub struct Round(pub u64);
impl fmt::Display for Round {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { write!(f, "{}", self.0) }
}
#[derive(Debug)]
pub struct Validator(pub [u8; 20]);
impl fmt::Display for Validator {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { write!(f, "{:?}", self.0) }
}
#[derive(Debug)]
pub struct BlockHash(pub [u8; 32]);
#[derive(Debug)]
pub struct TxHash(pub [u8; 32]);
#[derive(Debug)]
pub struct Broadcaster(pub [u8; 20]);
#[derive(Debug)]
pub struct NodeIp(pub [u8; 4]);
impl fmt::Display for NodeIp {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { write!(f, "{}", Ipv4Addr::from(self.0)) }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Hardfork mismatch hardfork={0} expected={1}")]
    V00(Hardfork, Hardfork),
    #[error("Failed to verify signature")]
    V01,
    #[error("Failed to verify qc signature")]
    V02,
    #[error("Bad block round {0} < {1}")]
    V03(Round, Round),
    #[error("Block already registered {0:?}")]
    V04(BlockHash),
    #[error("Qc round is before hardfork round")]
    V05,
    #[error("Invalid genesis qc")]
    V06,
    #[error("Qc does not have quorum")]
    V07,
    #[error("Tc does not have quorum")]
    V08,
    #[error("Failed to verify tc signature")]
    V09,
    #[error("Timeout has bad qc")]
    V10,
    #[error("Tc has bad qc")]
    V11,
    #[error("Bad tc block qc round {0}")]
    V12(Round),
    #[error("Bad block proposer proposer={0} expected={1}")]
    V13(Validator, Validator),
    #[error("Bad heartbeat ack destination heartbeat_validator={0} expected={1}")]
    V14(Validator, Validator),
    #[error("Empty validators")]
    V15,
    #[error("Proposer equivocation\nknown_block={0}\nnew_block={1}")]
    V16(String, String),
    #[error("Rpc data not found")]
    V17,
    #[error("Rpc request failed for every peer asked")]
    V18,
    #[error("RPC ask_peer error: {0}")]
    V19(String),
    #[error("Rpc response does not answer the request")]
    V20,
    #[error("No client blocks to verify")]
    V21,
    #[error("Client block invalid qc round round={0} expected={1}")]
    V22(Round, Round),
    #[error("Client block invalid qc hash hash={0:?} expected={1:?}")]
    V23(BlockHash, BlockHash),
    #[error("Client block invalid tx {0:?}")]
    V24(TxHash),
    #[error("Client block tx hashes do not match block")]
    V25,
    #[error("Client block unexpected commit proof")]
    V26,
    #[error("Client block missing commit proof")]
    V27,
    #[error("Client block missing tx {0:?}")]
    V28(TxHash),
    #[error("Commit proof block invalid child qc")]
    V29,
    #[error("Commit proof block invalid grandchild qc")]
    V30,
    #[error("Commit proof blocks are not from consecutive rounds")]
    V31,
    #[error("RPC request error: {0}")]
    V32(String),
    #[error("Could not deserialize message from node: {0}")]
    V33(Ipv4Addr),
    #[error("Validator and IP mismatch: {0} {1} != {2:?}")]
    V34(Validator, NodeIp, Option<NodeIp>),
    #[error("New tx is duplicate: {0:?}")]
    V35(TxHash),
    #[error("New tx already committed: {0:?}")]
    V36(TxHash),
    #[error("New tx not signed action: {0:?}")]
    V37(TxHash),
    #[error("Tx unexpected broadcaster: {1:?} {0:?}")]
    V38(TxHash, Broadcaster),
    #[error("Tx duplicate broadcaster nonce: {0:?} != {1:?}")]
    V39(TxHash, TxHash),
    #[error("Validator set missing at round {0}")]
    V40(Round),
    #[error("Block has too many txs {0}")]
    V41(usize),
    #[error("Block has duplicate tx {0:?}")]
    V42(TxHash),
    #[error("Tx too large: {0:?} n_bytes={1}")]
    V43(TxHash, usize),
    #[error("Signer is not a validator: {0}")]
    V44(Validator),
    #[error("Certified rounds out of order: {0}, {1}, {2}")]
    V45(Round, Round, Round),
}

const _: () = assert!(std::mem::size_of::<Error>() == 72);
