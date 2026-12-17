#![forbid(unsafe_code)]
#![allow(dead_code)]
use serde::{Deserialize, Serialize, Serializer};
use std::net::Ipv4Addr;

#[repr(C)]
pub struct Opaque<const N: usize>(pub [u8; N]);
impl<const N: usize> Serialize for Opaque<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0)
    }
}

#[repr(C)]
pub struct Opaque8<const N: usize>(pub [u64; N]);
impl<const N: usize> Serialize for Opaque8<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(std::hint::black_box(self).0[0])
    }
}

// 1. 0x4ec8c00 (640 B): LogBlock
#[repr(C)]
pub struct LogBlock {
    pub qc: Opaque8<12>,
    pub tc: Opaque8<8>,
    pub tx_hashes: Opaque8<2>,
    pub round: Opaque8<1>,
    pub hash: Opaque<32>,
    pub time: Opaque<12>,
    pub proposer: Opaque<20>,
}
impl Serialize for LogBlock {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut s = serializer.serialize_struct("LogBlock", 7)?;
        s.serialize_field("proposer", &self.proposer)?;
        s.serialize_field("round", &self.round)?;
        s.serialize_field("tx_hashes", &self.tx_hashes)?;
        s.serialize_field("time", &self.time)?;
        s.serialize_field("qc", &self.qc)?;
        s.serialize_field("tc", &self.tc)?;
        s.serialize_field("hash", &self.hash)?;
        s.end()
    }
}

// 2. 0x4ec9dc0 (574 B): RoundAdvanceReason
pub enum RoundAdvanceReason {
    Qc,
    Tc {
        suspect: Opaque<1>,
        last_vote_round: Opaque8<1>,
        proposer: Opaque8<9>,
        next_proposer: Opaque8<9>,
    },
}
impl Serialize for RoundAdvanceReason {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStructVariant;
        match self {
            Self::Qc => serializer.serialize_unit_variant("RoundAdvanceReason", 0, "Qc"),
            Self::Tc { proposer, next_proposer, suspect, last_vote_round } => {
                let mut s = serializer.serialize_struct_variant("RoundAdvanceReason", 1, "Tc", 4)?;
                s.serialize_field("proposer", proposer)?;
                s.serialize_field("next_proposer", next_proposer)?;
                s.serialize_field("suspect", suspect)?;
                s.serialize_field("last_vote_round", last_vote_round)?;
                s.end()
            }
        }
    }
}

// 3. 0x4ec8e80 (1166 B): LogEvent (untagged 4-variant enum)
pub enum MsgPayload {
    V0(Vec<u8>, [u64; 28]),
    V1, V2, V3, V4, V5, V6, V7,
}
impl Serialize for MsgPayload {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(0)
    }
}

#[derive(Serialize)]
#[serde(untagged)]
pub enum LogEvent {
    Msg {
        sender: Opaque<20>,
        msg: MsgPayload,
    },
    ExternalTx {
        external_tx: Opaque8<8>,
    },
    Rpc {
        request: Opaque8<1>,
        response: Opaque8<6>,
    },
    RpcFailed {
        rpc_failed: Opaque8<4>,
    },
}

// 4. 0x595f490 (441 B): ConsensusEpochStakes
#[repr(C)]
pub struct ConsensusEpochStakes {
    pub jailed_validators: Opaque8<4>,
    pub stakes: Opaque8<4>,
}
impl Serialize for ConsensusEpochStakes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut s = serializer.serialize_struct("ConsensusEpochStakes", 2)?;
        s.serialize_field("stakes", &self.stakes)?;
        s.serialize_field("jailed_validators", &self.jailed_validators)?;
        s.end()
    }
}

// 5. 0x595f650 (557 B): ConsensusVotePayload
#[repr(C)]
pub struct ConsensusVotePayload {
    pub block_hash: Opaque<32>,
    pub hardfork: Opaque8<2>,
    pub round: Opaque8<1>,
    pub certified_parent_round: Opaque8<1>,
    pub committed_round: Opaque8<1>,
    pub validator: Opaque<20>,
}
impl Serialize for ConsensusVotePayload {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut s = serializer.serialize_struct("ConsensusVotePayload", 6)?;
        s.serialize_field("validator", &self.validator)?;
        s.serialize_field("hardfork", &self.hardfork)?;
        s.serialize_field("round", &self.round)?;
        s.serialize_field("certified_parent_round", &self.certified_parent_round)?;
        s.serialize_field("committed_round", &self.committed_round)?;
        s.serialize_field("block_hash", &self.block_hash)?;
        s.end()
    }
}

// 6. 0x2cb1e00 (161 B): SentryIps::deserialize
#[derive(Deserialize)]
#[serde(try_from = "Vec<Ipv4Addr>")]
pub struct SentryIps(pub Vec<Ipv4Addr>);

impl TryFrom<Vec<Ipv4Addr>> for SentryIps {
    type Error = &'static str;
    fn try_from(v: Vec<Ipv4Addr>) -> Result<Self, Self::Error> {
        if v.len() <= 2 {
            Ok(Self(v))
        } else {
            Err("SentryIps can only have at most 2 IPs")
        }
    }
}
