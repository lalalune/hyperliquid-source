//! RE-009 #3923, the #115 ordered ABCI reply collector.
#![allow(dead_code)]
#[path = "../RE-009-node115-abci-round-outcome-map/probe/alloc.rs"]
mod allocator;
mod grouping;
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
#[path = "../RE-009-node115-abci-batch-fold/probe/up.rs"]
mod reply;
use grouping::*;
use l1_map::L1Map;

pub struct Header(pub Vec<([u8; 32], std::sync::Arc<()>)>);

#[unsafe(no_mangle)]
pub fn collect_replies(map: L1Map<u64, Bundle>, header: &Header) -> Vec<Bundle> {
    map.into_iter()
        .enumerate()
        .map(|(i, (index, bundle))| {
            debug_assert_eq!(index, i as u64);
            debug_assert_eq!(header.0[i].0, bundle.0);
            bundle
        })
        .collect()
}

const _: () = {
    assert!(size_of::<reply::Outcome>() == 64);
    assert!(size_of::<Bundle>() == 56 && size_of::<(u64, Bundle)>() == 64);
    assert!(size_of::<Ordered>() == 72);
};

#[cfg(test)]
mod cases;
