#![forbid(unsafe_code)]
//! Negative control: GossipStatus with 4 flat u64s instead of (u64, u64) tuple (must NOT match 0x2ce1730 or 0x5aabd20).

#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;

use bincode_fork::*;

pub mod node_types {
    pub mod round {
        use bincode_fork::*;
        pub struct Round(pub u64);
        impl Decode for Round {
            fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
                Ok(Round(Decode::decode(d)?))
            }
        }
    }
}

use node_types::round::Round;

pub struct NegGossipStatus {
    pub a: u64,
    pub b: u64,
    pub c: u64,
    pub d: u64,
    pub round: Option<Round>,
}

impl Decode for NegGossipStatus {
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        Ok(Self {
            a: Decode::decode(d)?,
            b: Decode::decode(d)?,
            c: Decode::decode(d)?,
            d: Decode::decode(d)?,
            round: Decode::decode(d)?,
        })
    }
}

fn main() {
    std::hint::black_box(
        <NegGossipStatus as Decode>::decode::<DecoderImpl<SliceReader<'static>, Configuration>> as *const (),
    );
}
