#![forbid(unsafe_code)]
//! Two node #115 codec paths with a shared ordering and map representation.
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
    #[inline(never)]
    fn decode<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        Ok(Self::from_vec(read_vec(d, entry)?))
    }
}
impl Weights {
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
    black_box(Pair::decode::<SliceReader> as *const ());
    black_box(Proofs::decode::<SliceReader> as *const ());
    black_box(Weights::decode::<SliceReader> as *const ());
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
