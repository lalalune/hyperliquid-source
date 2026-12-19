//! RE-001 3906 probe (MIT): drop glue of the owning L1Map iterator over 56-byte rows.
//! The row types are layout stand-ins: a 24-byte key and a 32-byte L1Map value with drop glue.
//! Only the enum shape, the row size and an out-of-line slice drop are evidenced.
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

/// The iterator of an owned L1Map, ring arm first. Tag 2 at offset 0 selects the ring arm, in #115 and here.
pub enum Owned<K, V> {
    Small(vec_deque::IntoIter<(K, V)>),
    Large(btree_map::IntoIter<K, V>),
}

pub type Rows = Owned<[u64; 3], L1Map<u64, String>>;

/// Two users that keep drop_in_place::<Rows> out of line.
#[unsafe(no_mangle)]
pub fn drop_boxes(a: Box<Rows>, b: Box<Rows>, c: Vec<Rows>) {
    drop(a);
    drop(c);
    drop(b);
}

#[unsafe(no_mangle)]
pub fn drop_opt(a: Option<Rows>, b: (u64, Rows)) -> u64 {
    drop(a);
    b.0
}

pub fn use_base() -> std::time::Duration {
    base::duration_from_seconds(1.0)
}
