#![forbid(unsafe_code)]
//! RE-005 heartbeat snapshot, adapted from the greeting-maps probe.
use bincode_fork::*;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[allow(dead_code)]
mod pair;
use pair::{vecs::read_vec, Pair, Proofs};
use support::{Proof, Signature};

type Key = [u8; 20];
type Row = (Key, u64);
pub enum Weights {
    Small(VecDeque<Row>),
    Large(BTreeMap<Key, u64>),
}

#[inline(never)]
fn entry<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Row, DecodeError> {
    Ok((decode_u8_array(d)?, u64::decode(d)?))
}

impl Decode for Weights {
    fn decode<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        Ok(Self::from_vec(read_vec(d, entry)?))
    }
}
impl Weights {
    #[inline(never)]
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

fn main() {
    use std::hint::black_box;
    black_box(<std::collections::btree_set::IntoIter<Key> as Iterator>::next as *const ());
    black_box(Pair::decode::<SliceReader> as *const ());
    black_box(Proofs::decode::<SliceReader> as *const ());

    black_box(Snapshot::decode::<SliceReader> as *const ());

    black_box(Prefix::decode::<SliceReader> as *const ());
    black_box(Group::decode::<SliceReader> as *const ());
    black_box(read_vec::<SliceReader, (Key, Signature)> as *const ());
    black_box(read_vec::<SliceReader, (Key, Proof)> as *const ());
    black_box(read_vec::<SliceReader, Row> as *const ());
    black_box(support::sort_weights as *const ());
}
pub struct Group(pub Weights, pub BTreeSet<[u8; 20]>);

#[inline(never)]
fn members<R: Reader>(
    d: &mut DecoderImpl<R, Configuration>,
) -> Result<BTreeSet<[u8; 20]>, DecodeError> {
    let n = usize::decode(d)?;
    if d.config.limit().is_some() {
        d.claim_bytes_read(n.checked_mul(20).ok_or(DecodeError::LimitExceeded)?)?;
    }
    let mut set = BTreeSet::new();
    for _ in 0..n {
        if d.config.limit().is_some() {
            d.bytes_read -= 20;
        }
        set.insert(decode_u8_array(d)?);
    }
    Ok(set)
}
impl Decode for Group {
    #[inline(never)]
    fn decode<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        Ok(Self(Decode::decode(d)?, members(d)?))
    }
}
pub struct Prefix(pub Option<Group>, pub Option<BTreeSet<Key>>);
#[inline]
fn tag<R: Reader>(
    d: &mut DecoderImpl<R, Configuration>,
    type_name: &'static str,
) -> Result<Option<()>, DecodeError> {
    let v = byte(d)?;
    match v {
        0 => Ok(None),
        1 => Ok(Some(())),
        n => Err(DecodeError::UnexpectedVariant {
            found: n as u32,
            allowed: &AllowedEnumVariants::Range { max: 1, min: 0 },
            type_name,
        }),
    }
}
#[inline]
fn byte<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<u8, DecodeError> {
    d.claim_bytes_read(1)?;
    if let Some(buf) = d.reader.peek_read(1) {
        let byte = buf[0];
        d.reader.consume(1);
        Ok(byte)
    } else {
        let mut b = [0];
        d.reader.read(&mut b)?;
        Ok(b[0])
    }
}
fn maybe<R: Reader, T>(
    d: &mut DecoderImpl<R, Configuration>,
    f: impl FnOnce(&mut DecoderImpl<R, Configuration>) -> Result<T, DecodeError>,
    type_name: &'static str,
) -> Result<Option<T>, DecodeError> {
    match tag(d, type_name)? {
        Some(_) => {
            let val = f(d)?;
            Ok(Some(val))
        }
        None => Ok(None),
    }
}
impl Decode for Prefix {
    #[inline(never)]
    fn decode<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        Ok(Self(maybe(d,Group::decode,"core::option::Option<node::consensus::validator_stakes::ValidatorStakes>")?,
 maybe(d,members,"core::option::Option<alloc::collections::btree::set::BTreeSet<node::consensus::validator::Validator>>")?))
    }
}

pub struct Snapshot(pub Prefix, pub Weights);
impl Decode for Snapshot {
    #[inline(never)]
    fn decode<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        Ok(Self(Decode::decode(d)?, Weights::decode(d)?))
    }
}
