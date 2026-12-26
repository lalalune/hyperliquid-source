//! What frees an optional map of the fee state. Project-authored, MIT. The names are descriptive.
use std::collections::{BTreeMap, VecDeque};
use std::{hint::black_box, ptr::drop_in_place};

pub type Address = [u8; 20];
pub type Digest = [u8; 32];
/// `base/src/l1_map`: a sorted ring for few rows, a tree for many.
pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
/// A record that holds such a map, so that the glue of the option has a user next to it.
pub struct Holder<K, V> { pub name: String, pub map: Option<L1Map<K, V>>, pub rows: Vec<Option<L1Map<K, V>>> }

macro_rules! glue { ($($t:ty),*) => { $( black_box(drop_in_place::<$t> as unsafe fn(*mut $t)); )* } }
macro_rules! map { ($name:ident, $k:ty, $v:ty) => {
    #[inline(never)] pub fn $name() {
        glue!(Option<L1Map<$k, $v>>, L1Map<$k, $v>, BTreeMap<$k, $v>, Holder<$k, $v>, Vec<Holder<$k, $v>>);
    }
} }
map!(amounts, Address, u64);
map!(digests, Digest, ());
pub fn all() { amounts(); digests(); }
