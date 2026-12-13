//! #115 signing preimages (0x5823db0), domain separation (0x57e8d40) and
//! the three public secp256k1 recovery calls behind 0x1536a90.
//! See RE-008-node115-consensus-signing for field offsets and comparison bounds.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use secp256k1::ecdsa::{RecoverableSignature, RecoveryId};
use secp256k1::{Message, Secp256k1, VerifyOnly};

use crate::admission::AdmissionPrimitives;
use crate::certificate_caller::{Block, serialize_variant_zero};
use crate::nested_certificate::{
    digest::PREFIX, keccak::Hasher, primitives::NodePrimitives, recover,
};
use crate::varint_writer::{Error, write_u64};
use crate::{
    Address, PeerMsgSigningPayload, SIGNING_TAG_STATUS, TimeoutSigningPayload, VoteSigningPayload,
    write_varint_u32, zigzag_encode_i64,
};

/// The two map sites in a snapshot have separate deque encoders but share
/// the tree encoder. Deques are already in native iteration order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SnapshotMap {
    Ring(VecDeque<(Address, u64)>),
    Tree(BTreeMap<Address, u64>),
}

impl SnapshotMap {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            Self::Ring(rows) => {
                write_u64(out, rows.len() as u64)?;
                for (key, value) in rows {
                    out.extend_from_slice(key);
                    write_u64(out, *value)?;
                }
            }
            Self::Tree(rows) => {
                write_u64(out, rows.len() as u64)?;
                for (key, value) in rows {
                    out.extend_from_slice(key);
                    write_u64(out, *value)?;
                }
            }
        }
        Ok(())
    }
}

fn encode_addresses(out: &mut Vec<u8>, addresses: &BTreeSet<Address>) -> Result<(), Error> {
    write_u64(out, addresses.len() as u64)?;
    for key in addresses {
        out.extend_from_slice(key);
    }
    Ok(())
}

/// Logical fields of 0x4e05ad0. The first optional pair is written before
/// the independent optional set, despite the opposite in-memory order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StatusSnapshot {
    pub map_and_set: Option<(SnapshotMap, BTreeSet<Address>)>,
    pub addresses: Option<BTreeSet<Address>>,
    pub values: SnapshotMap,
}

impl StatusSnapshot {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        out.push(u8::from(self.map_and_set.is_some()));
        if let Some((map, addresses)) = &self.map_and_set {
            map.encode(out)?;
            encode_addresses(out, addresses)?;
        }
        out.push(u8::from(self.addresses.is_some()));
        if let Some(addresses) = &self.addresses {
            encode_addresses(out, addresses)?;
        }
        self.values.encode(out)
    }
}

/// Tag 3 (0x5b561e0). Offset names retain the distinction between observed
/// scalar widths and interpretations of those values as clocks or rounds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StatusSigningPayload {
    pub sender: Address,
    pub word_78: u64,
    pub word_a4: u32,
    pub signed_80: i64,
    pub word_88: u64,
    pub snapshot: Option<StatusSnapshot>,
}

impl StatusSigningPayload {
    pub fn encode_signing_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut out = vec![SIGNING_TAG_STATUS];
        out.extend_from_slice(&self.sender);
        write_u64(&mut out, self.word_78)?;
        write_varint_u32(&mut out, self.word_a4)?;
        write_u64(&mut out, zigzag_encode_i64(self.signed_80))?;
        write_u64(&mut out, self.word_88)?;
        out.push(u8::from(self.snapshot.is_some()));
        if let Some(snapshot) = &self.snapshot {
            snapshot.encode(&mut out)?;
        }
        Ok(out)
    }
}

/// One arm per entry of both #115 signing dispatch tables. A block includes
/// its entire parent certificate. No outer signature is part of the preimage.
#[derive(Clone, Copy, Debug)]
pub enum SigningMessage<'a> {
    Block(&'a Block),
    Vote(&'a VoteSigningPayload),
    Timeout(&'a TimeoutSigningPayload),
    Status(&'a StatusSigningPayload),
    Peer(&'a PeerMsgSigningPayload),
}

impl SigningMessage<'_> {
    pub fn encode_signing_bytes(self) -> Result<Vec<u8>, Error> {
        match self {
            Self::Block(b) => Ok(serialize_variant_zero(b)),
            Self::Vote(v) => v.encode_signing_bytes(),
            Self::Timeout(t) => t.encode_signing_bytes(),
            Self::Status(s) => s.encode_signing_bytes(),
            Self::Peer(p) => p.encode_signing_bytes(),
        }
    }

    pub fn digest(self) -> Result<[u8; 32], Error> {
        let bytes = self.encode_signing_bytes()?;
        Ok(digest_body(bytes[0], &bytes[1..]))
    }
}

fn digest_body(tag: u8, body: &[u8]) -> [u8; 32] {
    let mut hash = Hasher::keccak256();
    hash.update(PREFIX);
    hash.update(&[tag]);
    hash.update(body);
    hash.finalize()
}

impl<C: recover::Secp256k1> AdmissionPrimitives for NodePrimitives<C> {
    fn digest_payload(&self, variant: u64, payload: &[u8]) -> [u8; 32] {
        digest_body(
            u8::try_from(variant).expect("one-byte signing variant"),
            payload,
        )
    }
}

/// Verification-only context. The existing recovery wrapper handles scalar
/// byte reversal, v normalization and the final address projection.
pub struct RecoveryContext(Secp256k1<VerifyOnly>);

impl recover::Secp256k1 for RecoveryContext {
    fn recover(
        &self,
        r: &[u8; 32],
        s: &[u8; 32],
        recovery_id: u8,
        digest: &[u8; 32],
    ) -> Option<[u8; 64]> {
        let mut compact = [0; 64];
        compact[..32].copy_from_slice(r);
        compact[32..].copy_from_slice(s);
        let id = RecoveryId::from_i32(i32::from(recovery_id)).ok()?;
        let signature = RecoverableSignature::from_compact(&compact, id).ok()?;
        let key = self
            .0
            .recover_ecdsa(&Message::from_digest(*digest), &signature)
            .ok()?;
        let mut xy = [0; 64];
        xy.copy_from_slice(&key.serialize_uncompressed()[1..]);
        Some(xy)
    }
}

/// Reuse this context across block admission, votes, nested QCs and TCs.
pub fn verification_primitives() -> NodePrimitives<RecoveryContext> {
    NodePrimitives {
        curve: RecoveryContext(Secp256k1::verification_only()),
    }
}
