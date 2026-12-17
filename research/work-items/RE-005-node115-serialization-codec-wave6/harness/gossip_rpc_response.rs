#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;

use bincode_fork::*;

pub mod consensus {
    pub mod verified {
        pub struct Unverified<T>(pub T);
    }
    pub mod client_block {
        use bincode_fork::*;
        pub struct ClientBlock(pub [u64; 2]);
        impl Decode for super::verified::Unverified<ClientBlock> {
            #[inline(never)]
            fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
                if std::hint::black_box(false) {
                    panic!("u");
                }
                let a: u64 = Decode::decode(std::hint::black_box(d))?;
                Ok(Self(ClientBlock([a, 0])))
            }
        }
    }
}

pub mod nv_stream {
    use bincode_fork::*;
    pub enum ClientBlocksError {
        V0,
        V1(u64, u64),
        V2,
        V3,
        V4,
        V5(u64, u64),
        V6(u64, u64),
    }
    impl Decode for ClientBlocksError {
        #[inline]
        fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
            match <u32 as Decode>::decode(d)? {
                0 => Ok(Self::V0),
                1 => Ok(Self::V1(Decode::decode(d)?, Decode::decode(d)?)),
                2 => Ok(Self::V2),
                3 => Ok(Self::V3),
                4 => Ok(Self::V4),
                5 => Ok(Self::V5(Decode::decode(d)?, Decode::decode(d)?)),
                6 => Ok(Self::V6(Decode::decode(d)?, Decode::decode(d)?)),
                found => Err(DecodeError::UnexpectedVariant {
                    type_name: "ClientBlocksError",
                    allowed: &AllowedEnumVariants::Range { min: 0, max: 6 },
                    found,
                }),
            }
        }
    }
}

pub mod gossip_rpc {
    use bincode_fork::*;
    use std::collections::{BTreeMap, VecDeque};
    use super::consensus::client_block::ClientBlock;
    use super::consensus::verified::Unverified;
    use super::nv_stream::ClientBlocksError;

    pub struct Round(pub u64);
    pub struct GossipStatus {
        pub a: u64,
        pub b: u64,
        pub p: (u64, u64),
        pub round: Option<Round>,
    }
    impl Decode for GossipStatus {
        #[inline(never)]
        fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
            let a = Decode::decode(std::hint::black_box(d))?;
            Ok(Self { a, b: 0, p: (0, 0), round: None })
        }
    }
    pub enum PeerMap {
        Vec(VecDeque<([u8; 4], (bool, usize))>),
        BTree(BTreeMap<[u8; 4], (bool, usize)>),
    }
    impl Decode for PeerMap {
        #[inline(never)]
        fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
            if std::hint::black_box(false) {
                panic!("p");
            }
            let _ = <u32 as Decode>::decode(std::hint::black_box(d))?;
            Ok(Self::Vec(VecDeque::new()))
        }
    }
    pub enum GossipRpcResponse {
        ClientBlocks(Result<Vec<Unverified<ClientBlock>>, ClientBlocksError>),
        Peers(signed_wrap::Wrap<PeerMap>),
        Status(Option<GossipStatus>),
    }
    impl Decode for GossipRpcResponse {
        fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
            match <u32 as Decode>::decode(d)? {
                0 => Ok(Self::ClientBlocks(Decode::decode(d)?)),
                1 => Ok(Self::Peers(Decode::decode(d)?)),
                2 => Ok(Self::Status(Decode::decode(d)?)),
                found => Err(DecodeError::UnexpectedVariant {
                    type_name: "GossipRpcResponse",
                    allowed: &AllowedEnumVariants::Range { min: 0, max: 2 },
                    found,
                }),
            }
        }
    }
}

fn main() {
    std::hint::black_box(
        <gossip_rpc::GossipRpcResponse as Decode>::decode::<DecoderImpl<SliceReader<'static>, Configuration>>
            as *const (),
    );
}
