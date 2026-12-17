#![forbid(unsafe_code)]
//! Negative control: AbciStreamGreeting with flat 3 u64s in Kind1 instead of (u64, (u64, u64)) (must NOT match 0x2ceaf00).

#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;

use bincode_fork::*;

pub enum GreetingHash {
    V0(Vec<u8>, [u64; 13]),
    V1,
    V2,
    V3,
    V4,
}
impl Decode for GreetingHash {
    #[inline(never)]
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        let _ = <u32 as Decode>::decode(std::hint::black_box(d))?;
        Ok(Self::V1)
    }
}

pub enum NegAbciStreamGreeting {
    Kind0 { blob: Vec<u8>, at_98: u64, hash: GreetingHash },
    Kind1 { a: u64, b: u64, c: u64 },
    Kind2,
    Kind3,
    Kind4,
    Kind5,
}

impl Decode for NegAbciStreamGreeting {
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        match <u32 as Decode>::decode(d)? {
            0 => Ok(Self::Kind0 {
                blob: decode_vec_fn(d, <u8 as Decode>::decode)?,
                at_98: Decode::decode(d)?,
                hash: Decode::decode(d)?,
            }),
            1 => Ok(Self::Kind1 {
                a: Decode::decode(d)?,
                b: Decode::decode(d)?,
                c: Decode::decode(d)?,
            }),
            2 => Ok(Self::Kind2),
            3 => Ok(Self::Kind3),
            4 => Ok(Self::Kind4),
            5 => Ok(Self::Kind5),
            found => Err(DecodeError::UnexpectedVariant {
                type_name: "AbciStreamGreeting",
                allowed: &AllowedEnumVariants::Range { min: 0, max: 5 },
                found,
            }),
        }
    }
}

fn main() {
    std::hint::black_box(
        <NegAbciStreamGreeting as Decode>::decode::<DecoderImpl<SliceReader<'static>, Configuration>> as *const (),
    );
}
