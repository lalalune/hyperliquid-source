//! MIT. Replay row representation, following the repository's l1x probe.
use std::collections::{BTreeMap, VecDeque};

pub enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> Map<K, V> {
    #[inline]
    pub fn from_rows(mut rows: Vec<(K, V)>) -> Self {
        rows.sort_by(|left, right| left.0.cmp(&right.0));
        rows.dedup_by(|later, earlier| {
            if later.0 != earlier.0 {
                return false;
            }
            std::mem::swap(later, earlier);
            true
        });
        Self::from_sorted(rows)
    }
    #[inline]
    fn from_sorted(rows: Vec<(K, V)>) -> Self {
        if rows.len() > 64 {
            Self::Large(rows.into_iter().collect())
        } else {
            let mut deque = VecDeque::from(rows);
            deque.shrink_to_fit();
            Self::Small(deque)
        }
    }
}
pub type Address = [u8; 20];
#[repr(C)]
pub struct Detail(pub [u64; 4], pub Vec<u8>, pub [u64; 11]);
#[repr(C)]
pub struct Value(pub Vec<Detail>, pub [u64; 11]);
pub type Row = (Address, Value);
pub type ReplayMap = Map<Address, Value>;
const _: () = assert!(
    size_of::<Row>() == 136 && std::mem::offset_of!(Row, 0) == 0 && size_of::<ReplayMap>() == 32
);

#[inline(never)]
pub fn upstream(rows: Vec<Row>) -> ReplayMap {
    ReplayMap::from_rows(rows)
}
