#![forbid(unsafe_code)]
//! Negative control: PeerConnectionStatus decoding connection_count before verified (must NOT match 0x26e5710).

#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;

use bincode_fork::*;

pub mod gossip_config {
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
}

pub mod gossip_rpc {
    use bincode_fork::*;

    pub struct PeerConnectionStatus {
        pub verified: bool,
        pub connection_count: usize,
    }

    impl Decode for PeerConnectionStatus {
        fn decode<D: Decoder>(decoder: &mut D) -> Result<Self, DecodeError> {
            let connection_count = Decode::decode(decoder)?;
            let verified = Decode::decode(decoder)?;
            Ok(PeerConnectionStatus { verified, connection_count })
        }
    }
}

use gossip_config::NodeIp;
use gossip_rpc::PeerConnectionStatus;

pub type NegPeerEntry = (NodeIp, PeerConnectionStatus);

fn main() {
    std::hint::black_box(
        <NegPeerEntry as Decode>::decode::<DecoderImpl<SliceReader<'static>, Configuration>>
            as fn(&mut DecoderImpl<SliceReader<'static>, Configuration>) -> Result<NegPeerEntry, DecodeError>,
    );
}
