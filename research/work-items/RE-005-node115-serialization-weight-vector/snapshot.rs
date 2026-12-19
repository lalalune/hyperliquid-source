#![forbid(unsafe_code)]
//! RE-005 heartbeat snapshot, adapted from the greeting-maps probe.
use bincode_fork::*;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[allow(dead_code)]
mod pair;
use pair::{vecs::read_vec, Pair, Proofs};
use support::{Proof, Signature};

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

type Key = [u8; 20];
type Row = (Key, u64);
pub enum Weights {
    Small(VecDeque<Row>),
    Large(BTreeMap<Key, u64>),
}

#[inline(never)]
fn entry<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Row, DecodeError> {
    Ok((Addr::decode(d)?.0 .0, u64::decode(d)?))
}

impl Decode for Weights {
    fn decode<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        Ok(Self::from_vec(read_vec(d, entry)?))
    }
}
impl Weights {
    #[inline(never)]
    fn from_reader<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        Ok(Self::collect_rows(read_vec(d, entry)?))
    }
    fn collect_rows(mut rows: Vec<Row>) -> Self {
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
    std::hint::black_box(bincode_fork::slow_paths());
    use std::hint::black_box;
    black_box(<std::collections::btree_set::IntoIter<Key> as Iterator>::next as *const ());
    black_box(Pair::decode::<SliceReader> as *const ());
    black_box(Proofs::decode::<SliceReader> as *const ());

    black_box(Weights::from_reader::<SliceReader> as *const ());
    black_box(Snapshot::decode::<SliceReader> as *const ());

    black_box(support::append as *const ());
    black_box(Prefix::decode::<SliceReader> as *const ());
    black_box(Group::decode::<SliceReader> as *const ());
    black_box(read_vec::<DecoderImpl<SliceReader, Configuration>, (Key, Signature)> as *const ());
    black_box(read_vec::<DecoderImpl<SliceReader, Configuration>, (Key, Proof)> as *const ());
    black_box(read_vec::<DecoderImpl<SliceReader, Configuration>, Row> as *const ());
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
        Ok(Self(Weights::from_reader(d)?, members(d)?))
    }
}
pub struct Prefix(pub Option<Group>, pub Option<BTreeSet<Key>>);
use options::maybe;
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
