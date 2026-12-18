pub mod consensus {
    pub mod types {
        use crate::{Group, Hash, Votes};
        pub struct Qc(pub Group, pub u64, pub u64, pub u64, pub Hash, pub Votes);
    }
    pub mod client_block {
        use crate::{timeout::Timeout as TimeoutCert, RecordQc as Qc};
        use bincode_fork::*;

        type DateTime = chrono::DateTime<chrono::Utc>;
        pub enum BlockParent {
            Qc(Qc),
            Timeout {
                certificate: TimeoutCert,
                extra: Option<Qc>,
            },
        }
        impl Decode for BlockParent {
            #[inline]
            fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
                #[cfg(upper)]
                let tag = bh::variant(d)?;
                #[cfg(not(upper))]
                let tag = u32::decode(d)?;
                match tag {
                    0 => Ok(Self::Qc(Decode::decode(d)?)),
                    1 => Ok(Self::Timeout {
                        certificate: Decode::decode(d)?,
                        extra: Decode::decode(d)?,
                    }),
                    found => Err(DecodeError::UnexpectedVariant {
                        type_name: "BlockParent",
                        allowed: &AllowedEnumVariants::Range { min: 0, max: 1 },
                        found,
                    }),
                }
            }
        }

        pub struct Address([u8; 20]);
        impl Decode for Address {
            #[cfg_attr(upper, inline(never))]
            #[cfg_attr(not(upper), inline)]
            fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
                Ok(Self(Decode::decode(d)?))
            }
        }
        pub struct Addr(Address);
        impl Decode for Addr {
            fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
                Ok(Self(Decode::decode(d)?))
            }
        }
        mod bh {
            use super::*;
            #[cfg(upper)]
            include!("variant.rs");
            pub struct BlockHeader {
                pub address: Addr,
                pub hashes: Vec<crate::Hash>,
                pub time: DateTime,
                pub parent: BlockParent,
            }
            impl Decode for BlockHeader {
                #[inline(never)]
                fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
                    Ok(Self {
                        address: Decode::decode(d)?,
                        hashes: decode_vec_fn(d, crate::Hash::decode)?,
                        time: Decode::decode(d)?,
                        parent: Decode::decode(d)?,
                    })
                }
            }
        }
        pub use bh::*;
    }
}
fn main() {
    std::hint::black_box(varint_decode_i64::<SliceReader> as *const ());
    use consensus::client_block::*;
    std::hint::black_box(
        BlockHeader::decode::<DecoderImpl<SliceReader, Configuration>> as *const (),
    );
    // Keep the Option reader available outside the header too.
    std::hint::black_box(
        Option::<RecordQc>::decode::<DecoderImpl<SliceReader, Configuration>> as *const (),
    );
    // Force a second iterator consumer so the QC cleanup shares dying_next.
    std::hint::black_box(
        <std::collections::btree_map::IntoIter<[u8; 20], Vote> as Iterator>::next as *const (),
    );
    std::hint::black_box(
        timeout::Timeout::decode::<DecoderImpl<SliceReader, Configuration>> as *const (),
    );
    std::hint::black_box(
        timeout::vecs::read_vec::<DecoderImpl<SliceReader, Configuration>> as *const (),
    );
    std::hint::black_box(read_vec::<DecoderImpl<SliceReader, Configuration>> as *const ());
    std::hint::black_box(host_sort as *const ());
    std::hint::black_box(support::host_timed as *const ());
}
