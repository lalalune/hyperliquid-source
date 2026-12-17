use base::records::hex;
use chrono::NaiveDateTime;
use serde::{Serialize, Serializer};
use std::hint::black_box;

pub struct Stamp(NaiveDateTime);
struct Iso<'a>(&'a &'a Stamp);
impl std::fmt::Display for Iso<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        std::fmt::Debug::fmt(&self.0 .0, f)
    }
}
impl Serialize for Stamp {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&Iso(&self))
    }
}

pub struct Key<const N: usize>([u8; N]);
macro_rules! key {
    ($n:literal) => {
        impl Serialize for Key<$n> {
            #[inline]
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                let mut buf = [0; 2 * $n + 2];
                serialize_raw(&mut buf, &self.0, s)
            }
        }
    };
}
key!(20);
key!(32);

#[derive(Serialize)]
pub struct Range {
    after_round: Round,
    until_block_hash: BlockHash,
}
#[repr(C)]
#[derive(Serialize)]
pub struct Status {
    n: u64,
    last_block_hash: Option<BlockHash>,
}
use std::net::Ipv4Addr;

#[derive(Serialize)]
pub struct Round(pub u64);
#[derive(Serialize)]
pub struct Hardfork {
    version: u64,
    round: Round,
}
#[derive(Serialize)]
pub struct ConsensusTxHash(pub Key<32>);
#[derive(Serialize)]
pub struct BlockHash(pub Key<32>);
#[derive(Serialize)]
pub struct Validator(pub Key<20>);
#[derive(Serialize)]
pub struct Broadcaster(pub Key<20>);
#[derive(Serialize)]
pub enum NodeIp {
    Ip(Ipv4Addr),
}

#[derive(Serialize)]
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
    BlockTcQcRound {
        qc_round: Round,
    },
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
use base::records::Writer;
use chrono::Utc;
macro_rules! wrap {
    ($($name:ident $ty:ty),*) => {
        $(
        #[inline(never)]
        pub fn $name(writer:&mut Writer,record:&$ty)->NaiveDateTime {
            let now=Utc::now().naive_utc();
            writer.write(now,&(Stamp(now),record));
            now
        }
        )*
        pub fn retain(){$(black_box($name as *const ());)*}
    }
}
#[derive(Serialize)]
pub struct Height {
    hardfork_version: u64,
    initial_height: u64,
    height: u64,
    scheduled_freeze_height: Option<u64>,
    consensus_time: Stamp,
    wall_clock_time: Stamp,
}

pub mod rpc {
    use super::*;
    wrap!(
        request(&str, Key<32>, Range, Option<Status>),
        failure(&str, Key<32>, Range, &Option<Status>, String)
    );
}

pub mod peer {
    use super::*;
    wrap!(
        replay(&str, &Range, Result<Status, &ConsensusError>),
        hashtext(&str, Key<32>, String)
    );
}

pub mod text {
    use super::*;
    wrap!(
    address (&str,std::net::SocketAddr,String),
    height Height
    );
}

pub mod reply {
    use super::*;
    wrap!(outcome(&str, Key<20>, Range, Result<Status, &ConsensusError>));
}
pub fn retain() {
    rpc::retain();
    peer::retain();
    text::retain();
    reply::retain();
}
#[inline(never)]
fn serialize_raw<S: Serializer>(out: &mut [u8], bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(hex(out, bytes, false))
}
