//! Outer record writer at #115 ELF VA 0x4e09fe0..0x4e0a1f6.
//! Field names describe offsets, not application meaning. Nested codecs are supplied
//! by the caller; this does not infer their schemas or native ownership layout.
use crate::{Encode, EncodeError, EncoderImpl, Writer, enc::header_seconds};

/// The two present payload alternatives have no additional variant tag on wire.
/// The enclosing option writes the sole 0/1 presence octet.
pub enum PresentPayload<'a, A, B> {
    At38(&'a A),
    At30(&'a B),
}

/// Borrowed projection of the complete outer write sequence. On #115 the row
/// stride is 32 bytes; this generic API deliberately does not promise native ABI.
/// Target validation covers standard little-endian varint configuration.
pub struct StateRecord<'a, R, V, S, A, B, T> {
    pub scalar_at90: u64,
    pub rows: &'a [R],
    pub field_at18: &'a V,
    pub field_at98: &'a S,
    pub optional: Option<PresentPayload<'a, A, B>>,
    pub tail_at50: &'a T,
}

impl<R: Encode, V: Encode, S: Encode, A: Encode, B: Encode, T: Encode> Encode
    for StateRecord<'_, R, V, S, A, B, T>
{
    fn encode<W: Writer>(&self, e: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        e.write_u64(self.scalar_at90)?;
        e.write_usize(self.rows.len())?;
        for row in self.rows {
            row.encode(e)?;
        }
        self.field_at18.encode(e)?;
        self.field_at98.encode(e)?;
        match &self.optional {
            None => e.write_u8(0)?,
            Some(payload) => {
                e.write_u8(1)?;
                match payload {
                    PresentPayload::At38(value) => value.encode(e)?,
                    PresentPayload::At30(value) => value.encode(e)?,
                }
            }
        }
        self.tail_at50.encode(e)
    }
}

type Address = [u8; 20];

/// One 32-byte row of the vector at +0: 0x542c500 (size) and 0x542c880 (write).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetRow {
    pub word: u64,
    /// A B-tree set on #115, so in ascending order.
    pub keys: Vec<Address>,
}

impl Encode for SetRow {
    fn encode<W: Writer>(&self, e: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        e.write_u64(self.word)?;
        self.keys.encode(e)
    }
}

/// One 64-byte row of the vector at +0x18: 0x5b56ac0 (size) and 0x5b56bf0 (write).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupRow {
    pub word: u64,
    /// A ring in stored order or a B-tree map; the wire bytes do not tell which.
    pub values: Vec<(Address, u64)>,
    pub keys: Vec<Address>,
}

impl Encode for GroupRow {
    fn encode<W: Writer>(&self, e: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        e.write_u64(self.word)?;
        self.values.encode(e)?;
        self.keys.encode(e)
    }
}

/// One row of the optional map: +0x30 is the ring (0x5828000, 0x5826990), +0x38 the
/// B-tree (0x5201840, 0x5200b30). The timestamp (0x4eca960, 0x4eca830) is encoded as in
/// `BlockHeaderWire`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DatedRow {
    pub address: Address,
    pub packed_date: u32,
    pub second_of_day: u32,
    pub nanoseconds: u32,
}

impl Encode for DatedRow {
    fn encode<W: Writer>(&self, e: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        e.write_bytes(&self.address)?;
        e.write_i64(header_seconds(self.packed_date, self.second_of_day))?;
        e.write_u32(self.nanoseconds)
    }
}

/// The fields at +0x50, +0x68, +0x80 and +0x88: inline in 0x4e09dd0, 0x582bf00 (write).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordTail {
    pub first: Vec<Address>,
    pub second: Vec<Address>,
    pub word: u64,
    pub flag: u8,
}

impl Encode for RecordTail {
    fn encode<W: Writer>(&self, e: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        self.first.encode(e)?;
        self.second.encode(e)?;
        e.write_u64(self.word)?;
        e.write_u8(self.flag)
    }
}
