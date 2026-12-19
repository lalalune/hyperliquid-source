//! IndexMap<20-byte key, V, std RandomState>::entry(k).or_default() (node 115 0x4e37170, 0x2a8cbc0).
//! The types and exercisers are the ones of the wave-21 indexmap census (mix lane), unchanged;
//! exd also calls get_index_of and swap_remove_full, so RawTable::find of the shared equivalent
//! closure stays out of line and IndexMapCore::entry is inlined into od_a, as in the node.
#![allow(dead_code)]
include!("../../../../RE-002-node115-indexmap-hashbrown-wave21-census/harness/mix/common/types.rs");
use std::collections::hash_map::RandomState as S;

pub fn run_all(x: &[u8]) -> usize {
    let n = x.len() as u64;
    exd::<FB<20>, W<4>, S>(n);
    exd::<FB<20>, W<3>, S>(n);
    exd::<FB<20>, V64b, S>(n);
    exd::<FB<20>, VOD<7>, S>(n);
    exd::<FB<20>, VTD<25>, S>(n);
    0
}
