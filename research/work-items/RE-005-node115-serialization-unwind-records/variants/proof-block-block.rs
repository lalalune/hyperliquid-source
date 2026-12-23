#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;

use bincode_fork::*;
use signed_wrap::Signed;
use std::collections::{BTreeMap, VecDeque};

pub mod consensus {
    pub mod client_block {
        #[inline(never)]
        pub fn tail_probe(a: Box<u64>) -> u64 { *std::hint::black_box(a) + 1 }
        use crate::{BTreeMap, Signed, VecDeque};
        use bincode_fork::*;

        pub enum Map<K, V> {
            Vec(VecDeque<(K, V)>),
            BTree(BTreeMap<K, V>),
        }
        pub struct DateTime {
            pub d: i32,
            pub s: u32,
            pub n: u32,
        }

        pub struct Qc {
            pub fields: [u64; 5],
            pub hash: [u8; 32],
            pub votes: Map<[u8; 20], u64>,
        }

        pub struct TimeoutCert {
            pub field: u64,
            pub quorum: Qc,
            pub votes: Map<[u8; 20], u64>,
        }

        pub enum BlockParent {
            Qc(Qc),
            Timeout {
                certificate: TimeoutCert,
                extra: Option<Qc>,
            },
        }

        pub struct BlockHeader {
            pub address: [u8; 20],
            pub hashes: Vec<[u8; 32]>,
            pub time: DateTime,
            pub parent: BlockParent,
        }

        extern "Rust" {
            fn read_header(d: *mut ()) -> Result<BlockHeader, DecodeError>;
        }
        impl Decode for BlockHeader {
            #[inline(never)]
            fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
                // This declaration models the out-of-line decoder ABI. Object-only probe.
                unsafe { read_header(std::ptr::from_mut(d).cast()) }
            }
        }
        pub struct RawSignature {
            pub r: [u64; 4],
            pub s: [u64; 4],
            pub v: u8,
        }
        impl Decode for RawSignature {
            #[inline(never)]
            fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
                Ok(Self {
                    r: Decode::decode(d)?,
                    s: Decode::decode(d)?,
                    v: Decode::decode(d)?,
                })
            }
        }
        pub struct BlockSignature {
            pub r: [u64; 4],
            pub s: [u64; 4],
            pub v: u8,
        }
        impl Decode for BlockSignature {
            #[inline]
            fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
                let x = RawSignature::decode(d)?;
                Ok(Self {
                    r: x.r,
                    s: x.s,
                    v: x.v,
                })
            }
        }

        extern "Rust" {
            fn read_qc(d: *mut ()) -> Result<Qc, DecodeError>;
        }
        impl Decode for Qc {
            #[inline(never)]
            fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
                unsafe { read_qc(std::ptr::from_mut(d).cast()) }
            }
        }
        pub struct CommitProof {
            pub signed: Signed<BlockHeader, BlockSignature>,
            pub quorum: Qc,
        }
        impl Decode for CommitProof {
            #[inline(never)]
            fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
                Ok(Self {
                    signed: Decode::decode(d)?,
                    quorum: Decode::decode(d)?,
                })
            }
        }
        pub struct BlockWire {
            pub signed: Signed<BlockHeader, BlockSignature>,
            pub commit_proof: Option<CommitProof>,
        }
        impl Decode for BlockWire {
            #[inline(never)]
            fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
                Ok(Self {
                    signed: Decode::decode(d)?,
                    commit_proof: Decode::decode(d)?,
                })
            }
        }
    }
}

fn main() {
    std::hint::black_box(consensus::client_block::tail_probe as fn(Box<u64>) -> u64);
    use consensus::client_block::*;
    std::hint::black_box(
        <RawSignature as Decode>::decode::<DecoderImpl<SliceReader, Configuration>> as *const (),
    );
    std::hint::black_box(
        <CommitProof as Decode>::decode::<DecoderImpl<SliceReader<'static>, Configuration>>
            as *const (),
    );
    std::hint::black_box(
        <BlockWire as Decode>::decode::<DecoderImpl<SliceReader<'static>, Configuration>>
            as *const (),
    );
}
