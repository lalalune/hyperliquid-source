//! Origin-prefixed #115 frames: writer 0x581f160, reader 0x2b6aea0, which names the type "Msg".
//! Use standard configuration.
use crate::{
    AllowedEnumVariants, Decode, DecodeError, DecoderImpl, Encode, EncodeError, EncoderImpl, Reader, Writer,
    de::{BlockHeaderWire, BlockSignature, QuorumWire, TimeoutWire, decode_option, heartbeat},
};

#[derive(Debug, PartialEq, Eq)]
pub struct ForwardFrame {
    pub origin: [u8; 20],
    pub body: Body,
}

/// Vote rows retain wire order. No signature or consensus validation.
#[derive(Debug, PartialEq, Eq)]
pub enum Body {
    Opaque(Vec<u8>),
    Timeout(TimeoutWire),
    Header(BlockSignature, Box<BlockHeaderWire>),
    Vote(BlockSignature, [u8; 20], [u64; 5], [u8; 32]),
    TimeoutVote(BlockSignature, [u8; 20], [u64; 3], QuorumWire),
    Status(BlockSignature, StatusWire),
    Pair(BlockSignature, [u8; 20], [u8; 20], u32, u64),
}

/// #115 0x2b6aea0: origin (0x2cd7d20), then a compact u32 (0x2cd79c0) through the table at 0x604ba4.
impl Decode for ForwardFrame {
    fn decode<R: Reader>(d: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        let origin = Decode::decode(d)?;
        // Each number is claimed on its own (0x2e41660, 0x2e41ae0, 0x2706b60, 0x2706fa0). Decoding
        // them as one array would claim all of them before the first read.
        let body = match d.read_u32()? {
            0 => Body::Opaque(d.decode_byte_vec()?),
            1 => Body::Timeout(Decode::decode(d)?),
            2 => Body::Header(Decode::decode(d)?, Decode::decode(d)?),
            3 => Body::Vote(Decode::decode(d)?, Decode::decode(d)?, words(d)?, Decode::decode(d)?),
            4 => Body::TimeoutVote(Decode::decode(d)?, Decode::decode(d)?, words(d)?, Decode::decode(d)?),
            5 => Body::Status(Decode::decode(d)?, Decode::decode(d)?),
            6 => Body::Pair(
                Decode::decode(d)?,
                Decode::decode(d)?,
                Decode::decode(d)?,
                d.read_u32()?,
                d.read_u64()?,
            ),
            found => {
                return Err(DecodeError::UnexpectedVariant {
                    type_name: "Msg",
                    allowed: &AllowedEnumVariants::Range { min: 0, max: 6 },
                    found,
                });
            }
        };
        Ok(Self { origin, body })
    }
}

fn words<R: Reader, const N: usize>(d: &mut DecoderImpl<R>) -> Result<[u64; N], DecodeError> {
    let mut words = [0; N];
    for word in &mut words {
        *word = d.read_u64()?;
    }
    Ok(words)
}

impl Encode for ForwardFrame {
    fn encode<W: Writer>(&self, e: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        e.write_bytes(&self.origin)?;
        match &self.body {
            Body::Opaque(bytes) => {
                e.write_u8(0)?;
                bytes.as_slice().encode(e)
            }
            Body::Timeout(t) => {
                e.write_u8(1)?;
                t.encode(e)
            }
            Body::Header(sig, h) => {
                e.write_u8(2)?;
                sig.encode(e)?;
                h.encode(e)
            }
            Body::Vote(sig, a, words, hash) => {
                e.write_u8(3)?;
                sig.encode(e)?;
                e.write_bytes(a)?;
                words.encode(e)?;
                e.write_bytes(hash)
            }
            Body::TimeoutVote(sig, a, words, q) => {
                e.write_u8(4)?;
                sig.encode(e)?;
                e.write_bytes(a)?;
                words.encode(e)?;
                q.encode(e)
            }
            Body::Status(sig, status) => {
                e.write_u8(5)?;
                sig.encode(e)?;
                status.encode(e)
            }
            Body::Pair(sig, a, b, x, y) => {
                e.write_u8(6)?;
                sig.encode(e)?;
                e.write_bytes(a)?;
                e.write_bytes(b)?;
                e.write_u32(*x)?;
                e.write_u64(*y)
            }
        }
    }
}

type Address = [u8; 20];
type Rows = Vec<(Address, u64)>;

/// Status at 0x5b561e0. Numeric suffixes denote native offsets in hex.
#[derive(Debug, PartialEq, Eq)]
pub struct StatusWire {
    pub sender: Address,
    pub word_78: u64,
    pub word_a4: u32,
    pub signed_80: i64,
    pub word_88: u64,
    pub snapshot: Option<SnapshotWire>,
}

/// Preserve traversal order. Wire bytes do not distinguish tree from ring.
#[derive(Debug, PartialEq, Eq)]
pub struct SnapshotWire {
    pub map_and_set: Option<(Rows, Vec<Address>)>,
    pub addresses: Option<Vec<Address>>,
    pub values: Rows,
}

impl Decode for StatusWire {
    fn decode<R: Reader>(d: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        Ok(Self {
            sender: Decode::decode(d)?,
            word_78: d.read_u64()?,
            word_a4: d.read_u32()?,
            signed_80: d.read_i64()?,
            word_88: d.read_u64()?,
            snapshot: decode_option(d, heartbeat::SNAPSHOT)?,
        })
    }
}

impl Decode for SnapshotWire {
    fn decode<R: Reader>(d: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        Ok(Self {
            map_and_set: decode_option(d, heartbeat::STAKES)?,
            addresses: decode_option(d, heartbeat::SET)?,
            values: Decode::decode(d)?,
        })
    }
}

impl Encode for StatusWire {
    fn encode<W: Writer>(&self, e: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        e.write_bytes(&self.sender)?;
        e.write_u64(self.word_78)?;
        e.write_u32(self.word_a4)?;
        e.write_i64(self.signed_80)?;
        e.write_u64(self.word_88)?;
        self.snapshot.encode(e)
    }
}

fn write_rows<W: Writer>(
    e: &mut EncoderImpl<W>,
    rows: &[(Address, u64)],
) -> Result<(), EncodeError> {
    e.write_usize(rows.len())?;
    for (key, value) in rows {
        e.write_bytes(key)?;
        e.write_u64(*value)?;
    }
    Ok(())
}

fn write_addresses<W: Writer>(e: &mut EncoderImpl<W>, keys: &[Address]) -> Result<(), EncodeError> {
    e.write_usize(keys.len())?;
    for key in keys {
        e.write_bytes(key)?;
    }
    Ok(())
}

impl Encode for SnapshotWire {
    fn encode<W: Writer>(&self, e: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        // 0x59cdf40 emits the pair at +0x20 before the independent set at +0.
        e.write_u8(u8::from(self.map_and_set.is_some()))?;
        if let Some((rows, keys)) = &self.map_and_set {
            write_rows(e, rows)?;
            write_addresses(e, keys)?;
        }
        e.write_u8(u8::from(self.addresses.is_some()))?;
        if let Some(keys) = &self.addresses {
            write_addresses(e, keys)?;
        }
        write_rows(e, &self.values)
    }
}

/// Wire projection of the twelve-way writer at node #115 0x542cc40.
/// Variant names describe native tags, not recovered application meanings.
/// A, B and R supply the separately recovered nested record encoders. This
/// type does not promise the native boxed/Arc ownership layout or result ABI.
/// Target correspondence is restricted to the standard little-endian varint
/// configuration. `V11` preserves all eight bytes without float conversion.
pub enum Envelope12<'a, A, B, R> {
    V0(&'a A),
    V1(&'a [u8]),
    V2 { number: usize, fixed: &'a [u8; 32], rows: &'a [R] },
    V3 { number: usize, fixed: &'a [u8; 32] },
    V4(&'a B),
    V5,
    V6,
    V7,
    V8,
    V9 { number: usize, fixed: &'a [u8; 32] },
    V10 { number: usize, fixed: &'a [u8; 32] },
    V11([u8; 8]),
}

impl<A: Encode, B: Encode, R: Encode> Encode for Envelope12<'_, A, B, R> {
    fn encode<W: Writer>(&self, e: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        match self {
            Self::V0(value) => { e.write_u32(0)?; value.encode(e) }
            Self::V1(bytes) => {
                e.write_u32(1)?;
                e.write_usize(bytes.len())?;
                e.write_bytes(bytes)
            }
            Self::V2 { number, fixed, rows } => {
                e.write_u32(2)?;
                e.write_usize(*number)?;
                e.write_bytes(*fixed)?;
                e.write_usize(rows.len())?;
                for row in *rows { row.encode(e)?; }
                Ok(())
            }
            Self::V3 { number, fixed } => {
                e.write_u32(3)?;
                e.write_usize(*number)?;
                e.write_bytes(*fixed)
            }
            Self::V4(value) => { e.write_u32(4)?; value.encode(e) }
            Self::V5 => e.write_u32(5),
            Self::V6 => e.write_u32(6),
            Self::V7 => e.write_u32(7),
            Self::V8 => e.write_u32(8),
            Self::V9 { number, fixed } => {
                e.write_u32(9)?;
                e.write_usize(*number)?;
                e.write_bytes(*fixed)
            }
            Self::V10 { number, fixed } => {
                e.write_u32(10)?;
                e.write_usize(*number)?;
                e.write_bytes(*fixed)
            }
            Self::V11(bytes) => { e.write_u32(11)?; e.write_bytes(bytes) }
        }
    }
}
