//! Consensus message with the ownership and sizes shown by #115. The
//! destructor is 0x26b0c40 and the decoder 0x2b6aea0. All names except Msg are
//! ours, and fields named rest have a known size only.
#![allow(dead_code)]
use crate::scalar::{Decode, Reader, SliceReader};
use crate::{DecoderImpl, Message};
use bincode_fork::{AllowedEnumVariants, DecodeError};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

pub type Address = [u8; 20];
pub type Hash = [u8; 32];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    pub limbs: [u64; 8],
    pub recovery: u8,
}

/// Two-form map. Word 0 is a capacity or the niche isize::MIN.
#[derive(Debug)]
pub enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

#[derive(Debug)]
pub enum Set<K> {
    Small(VecDeque<K>),
    Tree(BTreeSet<K>),
}

/// 104 bytes. 96-byte rows or the tree walked by 0x2448aa0.
#[derive(Debug)]
pub struct Qc {
    pub signatures: Map<Address, Signature>,
    pub rest: [u64; 9],
}

/// 144 bytes, destructor 0x26afee0. 104-byte rows or the tree at 0x247e180.
#[derive(Debug)]
pub struct Tc {
    pub qc: Qc,
    pub timeouts: Map<Address, (u64, Signature)>,
    pub round: u64,
}

/// 248 bytes, destructor 0x26b1510.
#[derive(Debug)]
pub enum Justification {
    Timeout(Tc, Option<Qc>),
    Quorum(Qc),
}

/// 304 bytes.
#[derive(Debug)]
pub struct Block {
    pub parents: Vec<Hash>,
    pub justification: Justification,
    pub rest: [u64; 4],
}

#[derive(Debug)]
pub struct StatusHead {
    pub first: Option<BTreeMap<u64, u64>>,
    pub second: Option<(Set<Hash>, BTreeMap<u64, u64>)>,
}

/// 240 bytes. As one flat struct rustc would place `third` before `second`, the
/// reverse of 0x26b0c40, so the first two fields are nested.
#[derive(Debug)]
pub struct Status {
    pub head: StatusHead,
    pub third: Set<Hash>,
    pub rest: [u64; 15],
}

#[derive(Debug)]
pub enum Msg {
    Transactions(Arc<Vec<u64>>),
    Certificate(Tc),
    Proposal(Block, Signature),
    Vote([u64; 12], Signature),
    Timeout((Qc, [u64; 6]), Signature),
    Status(Option<Status>),
    Plain([u64; 37]),
}

/// The decoder reads the 20 bytes first and stores them last, at +0x178.
#[derive(Debug)]
pub struct Signed {
    pub sender: Address,
    pub msg: Msg,
}

static VARIANTS: AllowedEnumVariants = AllowedEnumVariants::Range { min: 0, max: 6 };

impl Message for Signed {
    /// The payloads of the seven tags are not decoded here.
    #[inline(never)]
    fn decode(decoder: &mut DecoderImpl<SliceReader<'_>>) -> Result<Self, DecodeError> {
        decoder.claim_bytes_read(20)?;
        let mut sender = [0; 20];
        decoder.reader.read(&mut sender)?;
        match <u32 as Decode>::decode(decoder)? {
            0..=6 => Err(DecodeError::Other("consensus payload")),
            found => Err(DecodeError::UnexpectedVariant {
                type_name: "Msg",
                allowed: &VARIANTS,
                found,
            }),
        }
    }
}
