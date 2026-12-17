#![forbid(unsafe_code)]
//! Clean-room <Map<NodeIp, PeerConnectionStatus> as Decode>::decode targeting node #115 0x4de6210 (599 B).

#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;

use bincode_fork::*;
use std::collections::{BTreeMap, VecDeque};
use types_crate::{cmp_key, host_sort, NodeIp, PeerConnectionStatus};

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
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        Ok(Self::from_vec(decode_vec_fn(d, <(K, V) as Decode>::decode)?))
    }
}

fn main() {
    std::hint::black_box(
        <Map<NodeIp, PeerConnectionStatus> as Decode>::decode::<DecoderImpl<SliceReader<'static>, Configuration>> as *const (),
    );
    std::hint::black_box(host_sort as *const ());
}
