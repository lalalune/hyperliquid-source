//! Force the alloc generic to have a stand-alone body for the FDE comparison.
use exchange::assets::PerpAsset;
use std::collections::BTreeMap;

type Map = BTreeMap<PerpAsset, ()>;
pub static LOOKUP: for<'a, 'b> fn(&'a Map, &'b PerpAsset) -> Option<&'a ()> = Map::get;
