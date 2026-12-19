//! ABCI stream values (#115 0x2ce1dc0). Use standard configuration.
//! GreetingHash preserves the wire rows. NormalizedGreetingHash reconstructs
//! the ordered maps used by the receiver, including duplicate handling.
use crate::{
    AllowedEnumVariants, Decode, DecodeError, DecoderImpl, Encode, EncodeError, EncoderImpl,
    Reader, Writer, de::BlockSignature,
};
use node115_bulk_record_decoder::Record;

type Row = ([u8; 20], BlockSignature);
// Vec decoding reserves and releases size_of::<T>() for each element.
// #115 0x232cfe0, 0x232c5f0 and 0x232be90 use these strides.
const _: () = assert!(size_of::<BlockSignature>() == 72 && size_of::<Row>() == 96);

mod normalized;
pub use normalized::SignatureMap;

/// Lossless row order, including repeated keys.
pub type GreetingHash = GreetingHashWith<Vec<Row>>;

/// Each map is sorted and deduplicated before reading the next field.
pub type NormalizedGreetingHash = GreetingHashWith<SignatureMap>;

const _: () =
    assert!(size_of::<SignatureMap>() == 32 && size_of::<NormalizedGreetingHash>() == 128);

impl Decode for SignatureMap {
    fn decode<R: Reader>(d: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        Ok(Self::from_wire(Vec::decode(d)?))
    }
}

impl Encode for SignatureMap {
    fn encode<W: Writer>(&self, e: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        match self {
            Self::Small(rows) => rows.encode(e),
            Self::Large(tree) => tree.encode(e),
        }
    }
}

/// The map representation only affects variant 1.
#[derive(Debug, PartialEq, Eq)]
pub enum GreetingHashWith<M> {
    Signatures {
        first: [u8; 32],
        left: Vec<BlockSignature>,
        right: Vec<BlockSignature>,
        last: [u8; 32],
    },
    Maps {
        first: [u8; 32],
        left: M,
        right: M,
        last: [u8; 32],
    },
    Fixed(Box<[Record; 3]>),
}

impl<M: Decode> Decode for GreetingHashWith<M> {
    fn decode<R: Reader>(d: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        Ok(match d.read_u32()? {
            0 => {
                // As for variant 1, #115 holds the first hash and both vectors as one value until
                // the last hash is read (0x582b520, 0x2ce1dc0). If the last hash fails, that value
                // is dropped in field order: the left vector is freed before the right (drops
                // 0x57e26b0 at 0x582bc36, 0x2c9cbb0).
                let head: ([u8; 32], Vec<BlockSignature>, Vec<BlockSignature>) =
                    Decode::decode(d)?;
                let last = Decode::decode(d)?;
                let (first, left, right) = head;
                Self::Signatures {
                    first,
                    left,
                    right,
                    last,
                }
            }
            1 => {
                // #115 decodes the first hash and both maps as one value (0x5ad0aa0, 0x27392f0)
                // before the last hash. If the last hash fails, that value is dropped in field
                // order: the left map is freed before the right (drops 0x57e5b20, 0x2cabdf0).
                let head: ([u8; 32], M, M) = Decode::decode(d)?;
                let last = Decode::decode(d)?;
                let (first, left, right) = head;
                Self::Maps {
                    first,
                    left,
                    right,
                    last,
                }
            }
            // Three independent record reads (0x2cd9710; 0x5968840 from 0x4e05c10), then one
            // 0x1830-byte box. No array-wide reservation.
            2 => Self::Fixed(Box::new([
                Record::decode(d)?,
                Record::decode(d)?,
                Record::decode(d)?,
            ])),
            found => {
                return Err(DecodeError::UnexpectedVariant {
                    type_name: "GreetingHash",
                    allowed: &AllowedEnumVariants::Range { min: 0, max: 2 },
                    found,
                });
            }
        })
    }
}

impl Encode for Record {
    fn encode<W: Writer>(&self, e: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        self.fields[0].encode(e)?;
        self.fields[1].encode(e)?;
        e.write_bytes(&self.bytes)
    }
}

impl<M: Encode> Encode for GreetingHashWith<M> {
    fn encode<W: Writer>(&self, e: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        match self {
            Self::Signatures {
                first,
                left,
                right,
                last,
            } => {
                e.write_u32(0)?;
                e.write_bytes(first)?;
                left.encode(e)?;
                right.encode(e)?;
                e.write_bytes(last)
            }
            Self::Maps {
                first,
                left,
                right,
                last,
            } => {
                e.write_u32(1)?;
                e.write_bytes(first)?;
                left.encode(e)?;
                right.encode(e)?;
                e.write_bytes(last)
            }
            Self::Fixed(parts) => {
                e.write_u32(2)?;
                // #115 0x2a01300 writes three records without an array length.
                parts[0].encode(e)?;
                parts[1].encode(e)?;
                parts[2].encode(e)?;
                Ok(())
            }
        }
    }
}

/// ABCI stream greeting at 0x2ceaf00, before transport framing.
/// Kind1 names use native offsets, in the order written at 0x2cd6fd5.
#[derive(Debug, PartialEq, Eq)]
pub enum AbciStreamGreeting {
    Kind0 {
        blob: Vec<u8>,
        at_98: u64,
        hash: Box<GreetingHash>,
    },
    Kind1 {
        at_18: u64,
        at_8: u64,
        at_10: u64,
    },
    Kind2,
    Kind3,
    Kind4,
    Kind5,
}

impl Decode for AbciStreamGreeting {
    fn decode<R: Reader>(d: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        Ok(match d.read_u32()? {
            0 => Self::Kind0 {
                blob: d.decode_byte_vec()?,
                at_98: d.read_u64()?,
                hash: Decode::decode(d)?,
            },
            1 => Self::Kind1 {
                at_18: d.read_u64()?,
                at_8: d.read_u64()?,
                at_10: d.read_u64()?,
            },
            2 => Self::Kind2,
            3 => Self::Kind3,
            4 => Self::Kind4,
            5 => Self::Kind5,
            found => {
                return Err(DecodeError::UnexpectedVariant {
                    type_name: "AbciStreamGreeting",
                    allowed: &AllowedEnumVariants::Range { min: 0, max: 5 },
                    found,
                });
            }
        })
    }
}

impl Encode for AbciStreamGreeting {
    fn encode<W: Writer>(&self, e: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        match self {
            Self::Kind0 { blob, at_98, hash } => {
                e.write_u32(0)?;
                blob.as_slice().encode(e)?;
                e.write_u64(*at_98)?;
                hash.encode(e)
            }
            Self::Kind1 { at_18, at_8, at_10 } => {
                e.write_u32(1)?;
                e.write_u64(*at_18)?;
                e.write_u64(*at_8)?;
                e.write_u64(*at_10)
            }
            Self::Kind2 => e.write_u32(2),
            Self::Kind3 => e.write_u32(3),
            Self::Kind4 => e.write_u32(4),
            Self::Kind5 => e.write_u32(5),
        }
    }
}

impl GreetingHash {
    /// Apply the map ordering and duplicate selection of #115 0x27392f0.
    /// Call after decoding when the original wire order is no longer needed.
    pub fn normalize_maps(&mut self) {
        if let Self::Maps { left, right, .. } = self {
            for rows in [left, right] {
                rows.sort_by_key(|row| row.0);
                compact_signatures(rows);
            }
        }
    }
}

// Both 0x2dafd5e and 0x2dd265a call 0x2318520 before the storage decision.
#[inline(never)]
fn compact_signatures(rows: &mut Vec<Row>) {
    rows.dedup_by(|later, kept| {
        if later.0 != kept.0 {
            return false;
        }
        std::mem::swap(later, kept);
        true
    });
}
