//! Insertion-ordered maps stored as a sequence of pairs.
use super::*;
use indexmap::IndexMap;
use std::hash::{BuildHasher, Hash};

/// An insertion-ordered map stored as a sequence of pairs; a repeated key is an error.
pub struct SeqMap<K, V, S = std::hash::RandomState>(pub IndexMap<K, V, S>);
impl<K, V, S: Default> Default for SeqMap<K, V, S> { fn default() -> Self { SeqMap(IndexMap::with_hasher(S::default())) } }
/// The variant for small integer keys.
pub type FastSeqMap<K, V> = SeqMap<K, V, rustc_hash::FxBuildHasher>;
impl<'de, K: Deserialize<'de> + Eq + Hash, V: Deserialize<'de>, S: Default + BuildHasher> Deserialize<'de> for SeqMap<K, V, S> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Pairs<K, V, S>(PhantomData<(K, V, S)>);
        impl<'de, K: Deserialize<'de> + Eq + Hash, V: Deserialize<'de>, S: Default + BuildHasher> Visitor<'de> for Pairs<K, V, S> {
            type Value = SeqMap<K, V, S>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "a sequenced map") }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<SeqMap<K, V, S>, A::Error> {
                let mut map = IndexMap::with_capacity_and_hasher(cautious::<(K, V)>(a.size_hint()), S::default());
                while let Some((k, v)) = a.next_element()? {
                    if map.insert(k, v).is_some() { return Err(de::Error::custom("duplicate key".to_string())); }
                }
                Ok(SeqMap(map))
            }
        }
        #[cfg(feature = "map-lookups")]
        std::hint::black_box((lookup::<K, V, S> as fn(_, _) -> _, change::<K, V, S> as fn(_, _) -> _, forget::<K, V, S> as fn(_, _) -> _));
        #[cfg(feature = "value-drops")]
        std::hint::black_box(std::ptr::drop_in_place::<V> as unsafe fn(_));
        d.deserialize_seq(Pairs(PhantomData))
    }
}

/// The state transitions look keys up too, so hashing a key has callers besides the insertion.
#[cfg(feature = "map-lookups")]
fn lookup<K: Eq + Hash, V, S: BuildHasher>(m: &IndexMap<K, V, S>, k: &K) -> Option<usize> { m.get_index_of(k) }
#[cfg(feature = "map-lookups")]
fn change<K: Eq + Hash, V, S: BuildHasher>(m: &mut IndexMap<K, V, S>, k: &K) -> bool { m.get_mut(k).is_some() }
#[cfg(feature = "map-lookups")]
fn forget<K: Eq + Hash, V, S: BuildHasher>(m: &mut IndexMap<K, V, S>, k: &K) -> Option<V> { m.swap_remove(k) }
