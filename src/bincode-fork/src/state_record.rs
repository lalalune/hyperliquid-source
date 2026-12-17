//! Outer record writer at #115 ELF VA 0x4e09fe0..0x4e0a1f6.
//! Field names describe offsets, not application meaning. Nested codecs are supplied
//! by the caller; this does not infer their schemas or native ownership layout.
use crate::{Encode, EncodeError, EncoderImpl, Writer};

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
