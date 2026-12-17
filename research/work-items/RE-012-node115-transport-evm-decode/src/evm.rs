//! EVM snapshot page. The wrapper 0x26ff830 contains this decoder.
use crate::bridge::with_fork;
use crate::scalar::{Decode, SliceReader};
use crate::{DecoderImpl, Message};
use bincode_fork::{AllowedEnumVariants, DecodeError};

pub type Row = (Box<[u8]>, Box<[u8]>);
type RowDecoder = fn(&mut DecoderImpl<SliceReader<'_>>) -> Result<Row, DecodeError>;

#[derive(Debug, PartialEq, Eq)]
pub enum EvmKvsMsg {
    Batch(Vec<Row>),
    Done,
}

impl Message for EvmKvsMsg {
    fn decode(decoder: &mut DecoderImpl<SliceReader<'_>>) -> Result<Self, DecodeError> {
        match u32::decode(decoder)? {
            0 => Ok(Self::Batch(rows::decode_rows(decoder, rows::decode_row)?)),
            1 => Ok(Self::Done),
            found => Err(DecodeError::UnexpectedVariant {
                type_name: "EvmKvsMsg",
                allowed: &AllowedEnumVariants::Range { min: 0, max: 1 },
                found,
            }),
        }
    }
}

pub mod rows {
    use super::*;

    /// 0x232c140 receives the row decoder 0x2cd7660 as a function pointer.
    #[inline(never)]
    pub fn decode_rows(
        decoder: &mut DecoderImpl<SliceReader<'_>>,
        row: RowDecoder,
    ) -> Result<Vec<Row>, DecodeError> {
        let count = with_fork(decoder, |d| d.read_usize())?;
        with_fork(decoder, |d| d.claim_container_read::<Row>(count))?;
        let mut rows = Vec::with_capacity(count.min(0x8000));
        for _ in 0..count {
            if decoder.config.limit.is_some() {
                decoder.bytes_read -= size_of::<Row>();
            }
            rows.push(row(decoder)?);
        }
        Ok(rows)
    }

    #[inline(never)]
    pub fn decode_row(decoder: &mut DecoderImpl<SliceReader<'_>>) -> Result<Row, DecodeError> {
        with_fork(decoder, |d| Ok((d.decode_byte_vec()?.into(), d.decode_byte_vec()?.into())))
    }
}
