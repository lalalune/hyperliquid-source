#![forbid(unsafe_code)]
//! Clean-room <AbciStreamGreeting as Decode>::decode targeting node #115 0x2ceaf00 (920 B).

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
const _: () = assert!(core::mem::size_of::<GreetingHash>() == 128);

impl Decode for GreetingHash {
    #[inline(never)]
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        let _ = <u32 as Decode>::decode(std::hint::black_box(d))?;
        Ok(Self::V1)
    }
}

pub enum AbciStreamGreeting {
    Kind0 { blob: Vec<u8>, at_98: u64, hash: GreetingHash },
    Kind1 { a: u64, pair: (u64, u64) },
    Kind2,
    Kind3,
    Kind4,
    Kind5,
}
const _: () = assert!(core::mem::size_of::<AbciStreamGreeting>() == 160);

impl Decode for AbciStreamGreeting {
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        match <u32 as Decode>::decode(d)? {
            0 => Ok(Self::Kind0 {
                blob: decode_vec_fn(d, <u8 as Decode>::decode)?,
                at_98: Decode::decode(d)?,
                hash: Decode::decode(d)?,
            }),
            1 => Ok(Self::Kind1 {
                a: Decode::decode(d)?,
                pair: Decode::decode(d)?,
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

#[inline(never)]
fn tail_probe(a: Box<u64>) -> u64 {
    *std::hint::black_box(a) + 1
}
fn main() {
    std::hint::black_box(tail_probe as fn(Box<u64>) -> u64);
    std::hint::black_box(
        <AbciStreamGreeting as Decode>::decode::<DecoderImpl<SliceReader<'static>, Configuration>> as *const (),
    );
}
