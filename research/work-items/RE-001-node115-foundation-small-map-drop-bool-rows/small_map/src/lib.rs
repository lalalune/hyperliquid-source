//! Map kept as sorted pairs up to 64 entries and as a B-tree above.
use std::collections::{BTreeMap, VecDeque};

mod build;
pub mod de;
pub use build::build;

pub enum SmallMap<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
