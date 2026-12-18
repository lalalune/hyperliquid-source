#![forbid(unsafe_code)]
//! RE-005 comparison harness. The address wrappers follow the addr20-u64 packet.
//! The record names describe layouts and do not identify the original Rust types.
use bincode_fork::*;

pub struct Inner(pub [u8; 20]);

impl Decode for Inner {
    fn decode<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        Ok(Inner(decode_u8_array::<20, _>(d)?))
    }
}

pub struct Addr(pub Inner);

impl Decode for Addr {
    fn decode<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        Ok(Addr(Inner::decode(d)?))
    }
}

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
pub struct Vote(pub [u64; 4], pub [u64; 4], pub u8);
type Row = ([u8; 20], Vote);
pub enum Votes {
    Small(VecDeque<Row>),
    Large(BTreeMap<[u8; 20], Vote>),
}
// Supporting implementation only. The compiled map constructor is outside the
// measured callers. See RE-008-node115-consensus-qc-reader for charge and tie rules.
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
impl Decode for Votes {
    #[inline(never)]
    fn decode<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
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
            let key = decode_u8_array(d)?;
            rows.push((key, Vote(limbs(d)?, limbs(d)?, u8::decode(d)?)));
        }
        rows.sort_by_key(|r| r.0);
        rows.dedup_by(|a, b| {
            if a.0 != b.0 {
                return false;
            }
            std::mem::swap(a, b);
            true
        });
        Ok(if rows.len() > 64 {
            Self::Large(rows.into_iter().collect())
        } else {
            let mut small = VecDeque::from(rows);
            small.shrink_to_fit();
            Self::Small(small)
        })
    }
}

pub struct RecordHash(pub Addr, pub Group, pub u64, pub u64, pub u64, pub Hash);
impl Decode for RecordHash {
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

pub struct RecordOuter(pub Addr, pub Group, pub u64, pub RecordQc);
impl Decode for RecordOuter {
    #[inline(never)]
    fn decode<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        Ok(Self(
            Decode::decode(d)?,
            Decode::decode(d)?,
            Decode::decode(d)?,
            Decode::decode(d)?,
        ))
    }
}
fn main() {
    std::hint::black_box(RecordHash::decode::<SliceReader<'static>> as *const ());
    std::hint::black_box(RecordQc::decode::<SliceReader<'static>> as *const ());
    std::hint::black_box(RecordOuter::decode::<SliceReader<'static>> as *const ());
}
