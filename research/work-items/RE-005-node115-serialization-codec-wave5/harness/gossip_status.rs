#![forbid(unsafe_code)]
//! Clean-room <GossipStatus as Decode>::decode targeting node #115 twin FDEs 0x2ce1730 & 0x5aabd20 (2x602 B).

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

pub struct GossipStatus {
    pub a: u64,
    pub b: u64,
    pub p: (u64, u64),
    pub round: Option<Round>,
}

impl Decode for GossipStatus {
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        Ok(Self {
            a: Decode::decode(d)?,
            b: Decode::decode(d)?,
            p: Decode::decode(d)?,
            round: Decode::decode(d)?,
        })
    }
}

fn main() {
    std::hint::black_box(
        <GossipStatus as Decode>::decode::<DecoderImpl<SliceReader<'static>, Configuration>> as *const (),
    );
}
