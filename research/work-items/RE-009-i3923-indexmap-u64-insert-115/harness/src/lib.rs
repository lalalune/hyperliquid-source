//! IndexMap<u64, u64, FxBuildHasher>::insert as one out-of-line instance (node 115 0x2a8d340).
//! The static function pointer only forces the instance; the body is indexmap 2.7.1 code.
use indexmap::IndexMap;
use rustc_hash::FxBuildHasher;

pub type Map = IndexMap<u64, u64, FxBuildHasher>;

pub static INSERT: fn(&mut Map, u64, u64) -> Option<u64> = Map::insert;
