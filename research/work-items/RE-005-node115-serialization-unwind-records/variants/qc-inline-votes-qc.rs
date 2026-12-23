#![forbid(unsafe_code)]
//! RE-005 node 115 QC decoder with inlined vote map normalization.
use bincode_fork::*;

#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;
use support::{host_sort, Vote};
pub struct Hash(pub [u8; 32]);
impl Decode for Hash {
    fn decode<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        Ok(Self(decode_u8_array(d)?))
    }
}
// A distinct pair decoder preserves the shared early error exit.
pub mod group {
    use super::*;
    pub struct Group(pub u64, pub u64);
    impl Decode for Group {
        fn decode<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
            Ok(Self(Decode::decode(d)?, Decode::decode(d)?))
        }
    }
}
use group::*;
use std::collections::{BTreeMap, VecDeque};
type Row = ([u8; 20], Vote);
pub enum Votes {
    Small(VecDeque<Row>),
    Large(BTreeMap<[u8; 20], Vote>),
}

#[inline(never)]
fn row<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Row, DecodeError> {
    let addr = decode_u8_array(d)?;
    Ok((addr, Vote(limbs(d)?, limbs(d)?, u8::decode(d)?)))
}
pub mod vecs {
    use super::*;
    #[inline(never)]
    pub fn read_vec<R: Reader>(
        d: &mut DecoderImpl<R, Configuration>,
        read: fn(&mut DecoderImpl<R, Configuration>) -> Result<Row, DecodeError>,
    ) -> Result<Vec<Row>, DecodeError> {
        let n = usize::decode(d)?;
        let stride = std::mem::size_of::<Row>();
        if d.config.limit().is_some() {
            d.claim_bytes_read(n.checked_mul(stride).ok_or(DecodeError::LimitExceeded)?)?;
        }
        let mut rows = Vec::with_capacity(n.min((1 << 20) / stride));
        for _ in 0..n {
            if d.config.limit().is_some() {
                d.bytes_read -= stride;
            }

            rows.push(read(d)?);
        }
        Ok(rows)
    }
}
use vecs::*;
fn limbs<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<[u64; 4], DecodeError> {
    d.claim_bytes_read(32)?;
    let mut words = [0; 4];
    for word in &mut words {
        if d.config.limit().is_some() {
            d.bytes_read -= 8;
        }
        *word = u64::decode(d)?;
    }
    Ok(words)
}

pub mod maps {
    use super::*;
    impl Decode for Votes {
        fn decode<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
            Ok(Self::from_vec(read_vec(d, row)?))
        }
    }
    impl Votes {
        fn from_vec(mut rows: Vec<Row>) -> Self {
            rows.sort_by(support::cmp_key);
            rows.dedup_by(|a, b| {
                if a.0 != b.0 {
                    return false;
                }
                std::mem::swap(a, b);
                true
            });
            Self::sorted_unique(rows)
        }

        fn sorted_unique(rows: Vec<Row>) -> Self {
            if rows.len() > 64 {
                Self::Large(rows.into_iter().collect())
            } else {
                let mut small = VecDeque::from(rows);
                small.shrink_to_fit();
                Self::Small(small)
            }
        }
    }
}
pub struct RecordQc(pub Group, pub u64, pub u64, pub u64, pub Hash, pub Votes);
impl Decode for RecordQc {
    #[inline(never)]
    fn decode<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        Ok(Self(
            Decode::decode(d)?,
            Decode::decode(d)?,
            Decode::decode(d)?,
            Decode::decode(d)?,
            Decode::decode(d)?,
            Decode::decode(d)?,
        ))
    }
}

#[inline(never)]
fn tail_probe(a: Box<u64>) -> u64 {
    *std::hint::black_box(a) + 1
}
fn main() {
    std::hint::black_box(tail_probe as fn(Box<u64>) -> u64);
    std::hint::black_box(RecordQc::decode::<SliceReader<'static>> as *const ());
    std::hint::black_box(read_vec::<SliceReader> as *const ());
    std::hint::black_box(host_sort as *const ());
}
