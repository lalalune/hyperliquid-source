#![forbid(unsafe_code)]
//! RE-005 node #115 0x5821aa0: bincode_fork::decode_from_slice::<AbciStreamGreeting, Configuration>. MIT.
//! Variant set and wire order follow src/bincode-fork/src/abci.rs. Kind1 fields are declared in offset order
//! (8, 0x10, 0x18); the arm evaluates them in wire order (0x18 first), which #115 stores show.
//! Hash is a layout stand-in: 128 B with its Result Err niche value 0x8000000000000004 at offset 0, as the
//! #115 caller compares. Its decoder (#115 0x582b520) is reached by a relocated call outside the window.
//! Hash::A holds a Box<dyn Any> so that dropping AbciStreamGreeting may unwind: #115 ends the function with a
//! terminate pad after the drop_in_place landing pad, which a provably nounwind drop does not produce.

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use bincode_fork::*;

pub enum Hash {
    A { v: Vec<u8>, d: Box<dyn core::any::Any>, rest: [u64; 11] },
    B,
    C,
    D,
    E,
}

impl Decode for Hash {
    #[inline(never)]
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        let _ = std::hint::black_box(d.reader());
        Err(DecodeError::LimitExceeded)
    }
}

pub enum AbciStreamGreeting {
    Kind0 { blob: Vec<u8>, at_98: u64, hash: Hash },
    Kind1 { at_8: u64, at_10: u64, at_18: u64 },
    Kind2,
    Kind3,
    Kind4,
    Kind5,
}

impl Decode for AbciStreamGreeting {
    #[inline]
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        let variant_index = <u32 as Decode>::decode(d)?;
        match variant_index {
            0 => Ok(Self::Kind0 {
                blob: decode_byte_vec(d)?,
                at_98: u64::decode(d)?,
                hash: Hash::decode(d)?,
            }),
            1 => Ok(Self::Kind1 {
                at_18: u64::decode(d)?,
                at_8: u64::decode(d)?,
                at_10: u64::decode(d)?,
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
        decode_from_slice::<AbciStreamGreeting, Configuration>
            as fn(&[u8], Configuration) -> Result<(AbciStreamGreeting, usize), DecodeError>,
    );
}
