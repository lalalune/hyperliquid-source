#![forbid(unsafe_code)]
//! RE-005 negative control for 0x5aaa460: the harness main.rs with NodeIp and PeerConnectionStatus in the crate root. MIT.

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use bincode_fork::*;
use std::net::Ipv4Addr;

pub enum NodeIp {
    Ip(Ipv4Addr),
}

impl Decode for NodeIp {
    fn decode<D: Decoder>(decoder: &mut D) -> Result<Self, DecodeError> {
        let variant_index = <u32 as Decode>::decode(decoder)?;
        match variant_index {
            0 => Ok(NodeIp::Ip(Decode::decode(decoder)?)),
            found => Err(DecodeError::UnexpectedVariant {
                type_name: "NodeIp",
                allowed: &AllowedEnumVariants::Range { min: 0, max: 0 },
                found,
            }),
        }
    }
}

pub struct PeerConnectionStatus {
    pub verified: bool,
    pub connection_count: usize,
}

impl Decode for PeerConnectionStatus {
    fn decode<D: Decoder>(decoder: &mut D) -> Result<Self, DecodeError> {
        Ok(PeerConnectionStatus {
            verified: Decode::decode(decoder)?,
            connection_count: Decode::decode(decoder)?,
        })
    }
}

pub type PeerEntry = (NodeIp, PeerConnectionStatus);

fn main() {
    std::hint::black_box(
        <PeerEntry as Decode>::decode::<DecoderImpl<SliceReader<'static>, Configuration>>
            as fn(&mut DecoderImpl<SliceReader<'static>, Configuration>) -> Result<PeerEntry, DecodeError>,
    );
}
