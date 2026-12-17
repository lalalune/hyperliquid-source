#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;

use bincode_fork::*;
use signed_wrap::Signed;
use std::collections::{BTreeMap, VecDeque};

pub mod consensus {
    pub mod client_block {
        use bincode_fork::*;
        use crate::{BTreeMap, Signed, VecDeque};

        pub enum Map<K, V> {
            Vec(VecDeque<(K, V)>),
            BTree(BTreeMap<K, V>),
        }
        pub struct DateTime {
            pub d: i32,
            pub s: u32,
            pub n: u32,
        }
        impl Decode for DateTime {
            #[inline(never)]
            fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
                if std::hint::black_box(false) {
                    panic!("dt");
                }
                let a = <u32 as Decode>::decode(std::hint::black_box(d))?;
                Ok(Self { d: a as i32, s: 0, n: 0 })
            }
        }
        pub struct Qc {
            pub fields: [u64; 5],
            pub hash: [u8; 32],
            pub votes: Map<[u8; 20], u64>,
        }
        impl Decode for Qc {
            #[inline(never)]
            fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
                if std::hint::black_box(false) {
                    panic!("qc");
                }
                let a = <u64 as Decode>::decode(std::hint::black_box(d))?;
                Ok(Self { fields: [a; 5], hash: [0; 32], votes: Map::Vec(VecDeque::new()) })
            }
        }
        pub struct TimeoutCert {
            pub field: u64,
            pub quorum: Qc,
            pub votes: Map<[u8; 20], u64>,
        }
        impl Decode for TimeoutCert {
            #[inline(never)]
            fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
                if std::hint::black_box(false) {
                    panic!("tc");
                }
                let a = <u64 as Decode>::decode(std::hint::black_box(d))?;
                Ok(Self {
                    field: a,
                    quorum: Qc { fields: [0; 5], hash: [0; 32], votes: Map::Vec(VecDeque::new()) },
                    votes: Map::Vec(VecDeque::new()),
                })
            }
        }
        pub enum BlockParent {
            Qc(Qc),
            Timeout { certificate: TimeoutCert, extra: Option<Qc> },
        }
        impl Decode for BlockParent {
            #[inline]
            fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
                match <u32 as Decode>::decode(d)? {
                    0 => Ok(Self::Qc(Decode::decode(d)?)),
                    1 => Ok(Self::Timeout {
                        certificate: Decode::decode(d)?,
                        extra: decode_opt_qc(d)?,
                    }),
                    found => Err(DecodeError::UnexpectedVariant {
                        type_name: "BlockParent",
                        allowed: &AllowedEnumVariants::Range { min: 0, max: 1 },
                        found,
                    }),
                }
            }
        }
        #[inline(never)]
        fn decode_opt_qc<D: Decoder>(d: &mut D) -> Result<Option<Qc>, DecodeError> {
            if std::hint::black_box(false) {
                panic!("oqc");
            }
            let _ = <u32 as Decode>::decode(std::hint::black_box(d))?;
            Ok(None)
        }
        pub struct BlockHeader {
            pub address: [u8; 20],
            pub hashes: Vec<[u8; 32]>,
            pub time: DateTime,
            pub parent: BlockParent,
        }
        impl Decode for BlockHeader {
            #[inline(never)]
            fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
                Ok(Self {
                    address: Decode::decode(d)?,
                    hashes: Decode::decode(d)?,
                    time: Decode::decode(d)?,
                    parent: Decode::decode(d)?,
                })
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
                let a = <u64 as Decode>::decode(std::hint::black_box(d))?;
                Ok(Self { r: [a; 4], s: [0; 4], v: 0 })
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
                Ok(Self { r: x.r, s: x.s, v: x.v })
            }
        }
        pub struct NegCommitProof {
            pub signed: Signed<BlockHeader, RawSignature>,
            pub quorum: Qc,
        }
        impl Decode for NegCommitProof {
            #[inline(never)]
            fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
                Ok(Self {
                    signed: Decode::decode(d)?,
                    quorum: Decode::decode(d)?,
                })
            }
        }
        pub struct NegBlockWire {
            pub signed: Signed<BlockHeader, RawSignature>,
            pub commit_proof: Option<NegCommitProof>,
        }
        impl Decode for NegBlockWire {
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
    use consensus::client_block::*;
    std::hint::black_box(
        <NegCommitProof as Decode>::decode::<DecoderImpl<SliceReader<'static>, Configuration>>
            as *const (),
    );
    std::hint::black_box(
        <NegBlockWire as Decode>::decode::<DecoderImpl<SliceReader<'static>, Configuration>>
            as *const (),
    );
}
