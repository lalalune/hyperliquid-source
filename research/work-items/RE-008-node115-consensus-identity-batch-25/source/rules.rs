//! Upstream crate of the model: the map type and its sort. MIT. Names are descriptive.
use std::collections::{BTreeMap, VecDeque};
pub type Address = [u8; 20];
/// A map kept as a sorted ring while it is small, 32 bytes.
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
/// Sorts entries by key. The library's merge sort is instantiated here and shared.
pub fn order<K: Ord, V>(entries: &mut [(K, V)]) {
    entries.sort_by(|a, b| a.0.cmp(&b.0));
}
/// Values of the maps. Their sizes are established. Their field types are not: `u32` gives the same
/// code as four bytes.
pub type Word = u64;
pub type Four = [u8; 4];
pub struct Pair(pub u64, pub u64);
pub struct Nine(pub [u64; 9]);
pub struct Quad(pub [u64; 4]);
macro_rules! orders {
    ($($name:ident: $k:ty, $v:ty;)*) => {$(
        /// Instantiates the sort.
        #[inline(never)]
        pub fn $name(entries: &mut [($k, $v)]) {
            order(entries)
        }
    )*};
}
orders! {
    order_words: Address, Word;
    order_fours: Address, Four;
    order_pairs: Address, Pair;
    order_nines: Address, Nine;
    order_quads: u64, Quad;
}
