#![forbid(unsafe_code)]
//! RE-005 node #115 0x5aaa460: <(NodeIp, PeerConnectionStatus) as Decode>::decode. MIT.
//! Element of the gossip peers address vector (24 B per row, RE-001-node115-odd-module-replay/peers-budget).
//! NodeIp follows src/node-runtime gossip_config RootNodeIp (single variant Ip(Ipv4Addr), bincode name
//! NodeIp in #115 .rodata); PeerConnectionStatus follows src/node-runtime gossip_rpc/child.rs
//! (verified: bool, then a count decoded by the usize decoder 0x5821340). The two types live in separate
//! modules: with both in the crate root the rebuild differs (negative/main_flat.rs, see rebuild.py --negative).

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use bincode_fork::*;

pub mod gossip_config {
    use bincode_fork::*;
    use std::net::Ipv4Addr;

    /// Derive-style enum decode: u32 index, then the variant body; other indices are UnexpectedVariant.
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

    /// Derive-style struct decode in declaration order.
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
    std::hint::black_box(
        <PeerEntry as Decode>::decode::<DecoderImpl<SliceReader<'static>, Configuration>>
            as fn(&mut DecoderImpl<SliceReader<'static>, Configuration>) -> Result<PeerEntry, DecodeError>,
    );
}
