#![forbid(unsafe_code)]
//! RE-005 node #115 0x5821940: bincode_fork::decode_from_slice::<EvmKvsMsg, Configuration>. MIT.
//! EvmKvsMsg follows src/node-runtime (Batch(Vec<(Box<[u8]>, Box<[u8]>)>) | Done) and RE-012 stream-protocols.
//! dec_row is a stub: the #115 element decoder at 0x4e04cc0 is reached only through a relocated
//! function-pointer field and is outside the compared window.

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use bincode_fork::*;

pub type Row = (Box<[u8]>, Box<[u8]>);

pub enum EvmKvsMsg {
    Batch(Vec<Row>),
    Done,
}

#[inline(never)]
pub fn dec_row<D: Decoder>(d: &mut D) -> Result<Row, DecodeError> {
    let _ = std::hint::black_box(d.reader());
    Err(DecodeError::LimitExceeded)
}

/// Derive-style variant decode: u32 index, then the variant body; other indices are UnexpectedVariant.
impl Decode for EvmKvsMsg {
    fn decode<D: Decoder>(decoder: &mut D) -> Result<Self, DecodeError> {
        let variant_index = <u32 as Decode>::decode(decoder)?;
        match variant_index {
            0 => Ok(EvmKvsMsg::Batch(decode_vec_with(decoder, dec_row::<D>)?)),
            1 => Ok(EvmKvsMsg::Done),
            found => Err(DecodeError::UnexpectedVariant {
                type_name: "EvmKvsMsg",
                allowed: &AllowedEnumVariants::Range { min: 0, max: 1 },
                found,
            }),
        }
    }
}

fn main() {
    std::hint::black_box(decode_from_slice::<u64, Configuration> as fn(&[u8], Configuration) -> Result<(u64, usize), DecodeError>);
    std::hint::black_box(
        decode_from_slice::<EvmKvsMsg, Configuration>
            as fn(&[u8], Configuration) -> Result<(EvmKvsMsg, usize), DecodeError>,
    );
}
