//! ABCI stream greeting with the ownership shown by its #115 destructor
//! 0x26b1a50. The hash is inline. Its maps are a small vector or a tree.
use crate::bridge::with_fork;
use crate::scalar::SliceReader;
use crate::{DecoderImpl, Message};
use bincode_fork::DecodeError;
use net_utils::stream_protocols::{
    AbciStreamGreeting as Wire, GreetingFixedPart, GreetingHash as WireHash, WireSignature,
};
use std::collections::{BTreeMap, VecDeque};

pub type Address = [u8; 20];

#[derive(Debug, PartialEq, Eq)]
pub enum SignatureMap {
    Small(VecDeque<(Address, WireSignature)>),
    Tree(BTreeMap<Address, WireSignature>),
}

/// The destructors at 0x26b1a50 and 0x26aa030 both call 0x26b7430 for the pair.
#[derive(Debug, PartialEq, Eq)]
pub struct Maps {
    pub first: [u8; 32],
    pub left: SignatureMap,
    pub right: SignatureMap,
    pub last: [u8; 32],
}

#[derive(Debug, PartialEq, Eq)]
pub enum GreetingHash {
    Signatures {
        first: [u8; 32],
        left: Vec<WireSignature>,
        right: Vec<WireSignature>,
        last: [u8; 32],
    },
    Maps(Maps),
    Fixed(Box<[GreetingFixedPart; 3]>),
}

#[derive(Debug, PartialEq, Eq)]
pub enum AbciStream {
    Kind0 {
        blob: Vec<u8>,
        height: u64,
        hash: GreetingHash,
    },
    Kind1([u64; 3]),
    Kind2,
    Kind3,
    Kind4,
    Kind5,
}

/// The peer set at 0x2dd2980 keeps at most 64 rows in the small form. The same
/// bound is assumed for these maps.
fn map(rows: Vec<(Address, WireSignature)>) -> SignatureMap {
    let rows: BTreeMap<_, _> = rows.into_iter().collect();
    if rows.len() <= 64 {
        SignatureMap::Small(rows.into_iter().collect())
    } else {
        SignatureMap::Tree(rows)
    }
}

impl Message for AbciStream {
    #[inline(never)]
    fn decode(decoder: &mut DecoderImpl<SliceReader<'_>>) -> Result<Self, DecodeError> {
        let wire = with_fork(decoder, |d| <Wire as bincode_fork::Decode>::decode(d))?;
        Ok(match wire {
            Wire::Kind0 { blob, height, hash } => Self::Kind0 {
                blob: blob.0,
                height,
                hash: match *hash {
                    WireHash::Signatures { first, left, right, last } => {
                        GreetingHash::Signatures { first, left, right, last }
                    }
                    WireHash::Maps { first, left, right, last } => {
                        GreetingHash::Maps(Maps { first, left: map(left), right: map(right), last })
                    }
                    WireHash::Fixed(parts) => GreetingHash::Fixed(parts),
                },
            },
            Wire::Kind1 { field0, field1, field2 } => Self::Kind1([field0, field1, field2]),
            Wire::Kind2 => Self::Kind2,
            Wire::Kind3 => Self::Kind3,
            Wire::Kind4 => Self::Kind4,
            Wire::Kind5 => Self::Kind5,
        })
    }
}
