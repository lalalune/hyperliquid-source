//! Map kept as sorted pairs up to 64 entries and as a B-tree above.
use std::collections::{BTreeMap, VecDeque};

mod build {
    use super::SmallMap;
    use std::collections::VecDeque;

    impl<K: Ord, V> SmallMap<K, V> {
        #[inline]
        fn from_sorted(pairs: Vec<(K, V)>) -> Self {
            if pairs.len() > 64 {
                SmallMap::Large(pairs.into_iter().collect())
            } else {
                let mut small = VecDeque::from(pairs);
                small.shrink_to_fit();
                SmallMap::Small(small)
            }
        }
    }

    /// `None` if two pairs have the same key.
    pub fn build<K: Ord, V>(mut pairs: Vec<(K, V)>) -> Option<SmallMap<K, V>> {
        pairs.sort_by(|a, b| a.0.cmp(&b.0));
        for rows in pairs.windows(2) {
            if rows[0].0 == rows[1].0 {
                return None;
            }
        }
        Some(SmallMap::from_sorted(pairs))
    }
}
#[path = "../../RE-001-node115-foundation-smallmap-content-wave5/small_map/src/de.rs"]
pub mod de;
pub use build::build;

pub enum SmallMap<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
use alt_state_decode::{NoVoter, Time};

use std::hint::black_box;

type Map = SmallMap<NoVoter, Time>;
const _: () = assert!(size_of::<(NoVoter, Time)>() == 12);

#[inline(never)]
pub fn exercise(data: &[u8]) {
    drop(black_box(rmp_serde::from_slice::<Map>(data)));
    if let Ok(text) = std::str::from_utf8(data) {
        drop(black_box(serde_json::from_str::<Map>(text)));
    }
}
