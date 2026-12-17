#![forbid(unsafe_code)]
//! Negative control: Map threshold 32 instead of 64 (must NOT match 0x4de6210).

#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;

use bincode_fork::*;
use std::collections::{BTreeMap, VecDeque};
use types_crate::{cmp_key, host_sort, NodeIp, PeerConnectionStatus};

pub enum NegMap<K, V> {
    Vec(VecDeque<(K, V)>),
    BTree(BTreeMap<K, V>),
}

impl<K: Ord, V> NegMap<K, V> {
    fn from_vec(mut rows: Vec<(K, V)>) -> Self {
        rows.sort_by(cmp_key);
        rows.dedup_by(|later, kept| {
            if later.0 != kept.0 {
                return false;
            }
            std::mem::swap(later, kept);
            true
        });
        if rows.len() > 32 {
            Self::BTree(rows.into_iter().collect())
        } else {
            let mut small = VecDeque::from(rows);
            small.shrink_to_fit();
            Self::Vec(small)
        }
    }
}

impl<K: Decode + Ord, V: Decode> Decode for NegMap<K, V> {
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        Ok(Self::from_vec(decode_vec_fn(d, <(K, V) as Decode>::decode)?))
    }
}

fn main() {
    std::hint::black_box(
        <NegMap<NodeIp, PeerConnectionStatus> as Decode>::decode::<DecoderImpl<SliceReader<'static>, Configuration>> as *const (),
    );
    std::hint::black_box(host_sort as *const ());
}
