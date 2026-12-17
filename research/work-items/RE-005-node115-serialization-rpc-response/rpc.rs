#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;

use bincode_fork::*;

pub mod consensus {
    pub mod verified {
        pub struct Unverified<T>(pub T);
    }
    pub mod client_block {
        use bincode_fork::*;
        use std::sync::Arc;
        pub struct ClientBlock(pub Arc<()>, pub Arc<Vec<()>>);
        extern "Rust" {
            fn client(d: *mut ()) -> Result<ClientBlock, DecodeError>;
        }
        impl Decode for super::verified::Unverified<ClientBlock> {
            #[inline(never)]
            fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
                // ABI boundary only. No client implementation is linked or executed.
                unsafe { client(std::ptr::from_mut(d).cast()).map(Self) }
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
        #[inline(never)]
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
    use super::consensus::client_block::ClientBlock;
    use super::consensus::verified::Unverified;
    use super::nv_stream::ClientBlocksError;
    use bincode_fork::*;
    use std::collections::{BTreeMap, VecDeque};

    use l1::node_types::round::Round;

    pub struct GossipStatus {
        pub a: u64,
        pub b: u64,
        pub p: (u64, u64),
        pub round: Option<Round>,
    }

    impl Decode for GossipStatus {
        #[inline(never)]
        fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
            Ok(Self {
                a: Decode::decode(d)?,
                b: Decode::decode(d)?,
                p: Decode::decode(d)?,
                round: Decode::decode(d)?,
            })
        }
    }

    pub enum Map<K, V> {
        Vec(VecDeque<(K, V)>),
        BTree(BTreeMap<K, V>),
    }

    impl<K: Ord, V> Map<K, V> {
        fn from_vec(mut rows: Vec<(K, V)>) -> Self {
            rows.sort_by(cmp_key);
            rows.dedup_by(|later, kept| {
                if later.0 != kept.0 {
                    return false;
                }
                std::mem::swap(later, kept);
                true
            });
            if rows.len() > 64 {
                Self::BTree(rows.into_iter().collect())
            } else {
                let mut small = VecDeque::from(rows);
                small.shrink_to_fit();
                Self::Vec(small)
            }
        }
    }

    impl<K: Decode + Ord, V: Decode> Decode for Map<K, V> {
        #[inline(never)]
        fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
            Ok(Self::from_vec(decode_vec_fn(
                d,
                <(K, V) as Decode>::decode,
            )?))
        }
    }

    type PeerMap = Map<types_crate::NodeIp, types_crate::PeerConnectionStatus>;
    use types_crate::cmp_key;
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
    std::hint::black_box(types_crate::host_sort as *const ());
    std::hint::black_box(
        <gossip_rpc::GossipRpcResponse as Decode>::decode::<
            DecoderImpl<SliceReader<'static>, Configuration>,
        > as *const (),
    );
}
