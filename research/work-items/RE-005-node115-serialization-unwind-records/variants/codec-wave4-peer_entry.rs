#![forbid(unsafe_code)]
//! Clean-room <(NodeIp, PeerConnectionStatus) as Decode>::decode targeting node #115 0x26e5710 (456 B, CGU-1 twin of 0x5aaa460).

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
            Ok(PeerConnectionStatus {
                verified: Decode::decode(decoder)?,
                connection_count: Decode::decode(decoder)?,
            })
        }
    }
}

use gossip_config::NodeIp;
use gossip_rpc::PeerConnectionStatus;

pub type PeerEntry = (NodeIp, PeerConnectionStatus);

fn main() {
    std::hint::black_box(<(NodeIp, u64) as Decode>::decode::<DecoderImpl<SliceReader<'static>, Configuration>> as fn(&mut DecoderImpl<SliceReader<'static>, Configuration>) -> Result<(NodeIp, u64), DecodeError>);
    std::hint::black_box(
        <PeerEntry as Decode>::decode::<DecoderImpl<SliceReader<'static>, Configuration>>
            as fn(&mut DecoderImpl<SliceReader<'static>, Configuration>) -> Result<PeerEntry, DecodeError>,
    );
}
