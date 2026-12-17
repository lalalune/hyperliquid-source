
use indexmap::IndexMap;
use serde::de::{Deserialize, DeserializeOwned, Deserializer, Error, SeqAccess, Visitor};
use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::{BuildHasher, Hash, Hasher};
use std::hint::black_box;
use std::marker::PhantomData;

#[derive(Clone, Default)]
pub struct FxHasher210 { hash: usize }
const FX_K: usize = 0xf1357aea2e62a9c5;
impl FxHasher210 {
    #[inline] fn add(&mut self, i: usize) { self.hash = self.hash.wrapping_add(i).wrapping_mul(FX_K).rotate_left(20); }
}
impl Hasher for FxHasher210 {
    #[inline] fn finish(&self) -> u64 { self.hash as u64 }
    #[inline] fn write(&mut self, mut b: &[u8]) {
        while b.len() >= 8 { self.add(u64::from_ne_bytes(b[..8].try_into().unwrap()) as usize); b = &b[8..]; }
        if b.len() >= 4 { self.add(u32::from_ne_bytes(b[..4].try_into().unwrap()) as usize); b = &b[4..]; }
        if b.len() >= 2 { self.add(u16::from_ne_bytes(b[..2].try_into().unwrap()) as usize); b = &b[2..]; }
        if !b.is_empty() { self.add(b[0] as usize); }
    }
    #[inline] fn write_u8(&mut self, i: u8) { self.add(i as usize); }
    #[inline] fn write_u16(&mut self, i: u16) { self.add(i as usize); }
    #[inline] fn write_u32(&mut self, i: u32) { self.add(i as usize); }
    #[inline] fn write_u64(&mut self, i: u64) { self.add(i as usize); }
    #[inline] fn write_usize(&mut self, i: usize) { self.add(i); }
}
#[derive(Clone, Copy, Default)]
pub struct FxBuildHasher210;
impl BuildHasher for FxBuildHasher210 {
    type Hasher = FxHasher210;
    #[inline] fn build_hasher(&self) -> FxHasher210 { FxHasher210 { hash: 0 } }
}

pub struct MapVisitor<K, V, S = RandomState>(PhantomData<(K, V, S)>);
#[inline]
fn cautious_cap<T>(hint: Option<usize>) -> usize {
    const MAX_PREALLOC_BYTES: usize = 1024 * 1024;
    let sz = core::mem::size_of::<T>();
    if sz == 0 { 0 } else { core::cmp::min(hint.unwrap_or(0), MAX_PREALLOC_BYTES / sz) }
}
impl<'de, K, V, S> Visitor<'de> for MapVisitor<K, V, S>
where
    K: Deserialize<'de> + Eq + Hash,
    V: Deserialize<'de>,
    S: BuildHasher + Default,
{
    type Value = IndexMap<K, V, S>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("a map") }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let cap = cautious_cap::<(K, V)>(seq.size_hint());
        let mut map = IndexMap::with_capacity_and_hasher(cap, S::default());
        while let Some((k, v)) = seq.next_element()? {
            if map.insert(k, v).is_some() {
                return Err(A::Error::custom(String::from("duplicate key")));
            }
        }
        Ok(map)
    }
}
pub struct DupMap<K, V, S = RandomState>(pub IndexMap<K, V, S>);
impl<'de, K, V, S> Deserialize<'de> for DupMap<K, V, S>
where
    K: Deserialize<'de> + Eq + Hash,
    V: Deserialize<'de>,
    S: BuildHasher + Default,
{
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_seq(MapVisitor(PhantomData)).map(DupMap)
    }
}


#[inline(never)] pub fn ins1<K: Eq + Hash, V, S: BuildHasher>(m: &mut IndexMap<K, V, S>, k: K, v: V) -> (usize, Option<V>) { m.insert_full(k, v) }
#[inline(never)] pub fn ins2<K: Eq + Hash, V, S: BuildHasher>(m: &mut IndexMap<K, V, S>, k: K, v: V) -> (usize, Option<V>) { m.insert_full(k, v) }
#[inline(never)] pub fn ins3<K: Eq + Hash, V, S: BuildHasher>(m: &mut IndexMap<K, V, S>, k: K, v: V) -> (usize, Option<V>) { m.insert_full(k, v) }
#[inline(never)] pub fn ins4<K: Eq + Hash, V, S: BuildHasher>(m: &mut IndexMap<K, V, S>, k: K, v: V) -> (usize, Option<V>) { m.insert_full(k, v) }
#[inline(never)] pub fn ins5<K: Eq + Hash, V, S: BuildHasher>(m: &mut IndexMap<K, V, S>, k: K, v: V) -> (usize, Option<V>) { m.insert_full(k, v) }
#[inline(never)] pub fn ins6<K: Eq + Hash, V, S: BuildHasher>(m: &mut IndexMap<K, V, S>, k: K, v: V) -> (usize, Option<V>) { m.insert_full(k, v) }
#[inline(never)] pub fn drive<K, V, S>(s: &str, b: &[u8], k: K, v: V)
where K: DeserializeOwned + Eq + Hash + Clone, V: DeserializeOwned + Clone, S: BuildHasher + Default
{
    let _ = black_box(serde_json::from_str::<DupMap<K, V, S>>(s));
    let _ = black_box(serde_json::from_slice::<DupMap<K, V, S>>(b));
    let _ = black_box(rmp_serde::from_slice::<DupMap<K, V, S>>(b));
    let mut m: IndexMap<K, V, S> = IndexMap::with_hasher(S::default());
    let _ = black_box(ins1(&mut m, k.clone(), v.clone()));
    let _ = black_box(ins2(&mut m, k.clone(), v.clone()));
    let _ = black_box(ins3(&mut m, k.clone(), v.clone()));
    let _ = black_box(ins4(&mut m, k.clone(), v.clone()));
    let _ = black_box(ins5(&mut m, k.clone(), v.clone()));
    let _ = black_box(ins6(&mut m, k, v));
    let _ = black_box(m);
}


#[derive(Clone, Default, PartialEq, Eq, Hash, serde::Deserialize)] pub struct K20(pub [u8; 20]);
#[derive(Clone, Default, PartialEq, Eq, Hash, serde::Deserialize)] pub struct K32(pub [u8; 32]);
#[derive(Clone, Default, PartialEq, Eq, Hash, serde::Deserialize)] pub struct K16(pub u64, pub u64);
#[derive(Clone, Default, PartialEq, Eq, Hash, serde::Deserialize)] pub struct K24a4(pub [u8; 20], pub u32);
#[derive(Clone, Default, PartialEq, Eq, Hash, serde::Deserialize)] pub struct K28a1(pub [u8; 28]);
#[derive(Clone, Default, PartialEq, Eq, Hash, serde::Deserialize)] pub struct K12a4(pub u32, pub u32, pub u32);
#[derive(Clone, Default, serde::Deserialize)] pub struct A1_20(pub [u8; 20]);
#[derive(Clone, Default, serde::Deserialize)] pub struct A1_24(pub [u8; 24]);
#[derive(Clone, Default, serde::Deserialize)] pub struct A1_28(pub [u8; 28]);
#[derive(Clone, Default, serde::Deserialize)] pub struct A1_32(pub [u8; 32]);
#[derive(Clone, Default, serde::Deserialize)] pub struct A1_20B(pub bool, pub [u8; 19]);
#[derive(Clone, Default, serde::Deserialize)] pub struct A1_28B(pub bool, pub [u8; 27]);
#[derive(Clone, Default, serde::Deserialize)] pub struct A4_32(pub [u32; 8]);
#[derive(Clone, Default, serde::Deserialize)] pub struct A4_28(pub [u32; 7]);
#[derive(Clone, Default, serde::Deserialize)] pub struct A4_20(pub [u32; 5]);
#[derive(Clone, Default, serde::Deserialize)] pub struct A4_32D(pub [u32; 8]);
impl Drop for A4_32D { #[inline(never)] fn drop(&mut self) { black_box(self); } }

#[derive(Clone, Default, serde::Deserialize)] pub struct CN8(pub [u64; 1]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DN8(pub [u64; 1]);
impl Drop for DN8 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CN16(pub [u64; 2]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DN16(pub [u64; 2]);
impl Drop for DN16 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CB16(pub bool, pub [u64; 1]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DB16(pub bool, pub [u64; 1]);
impl Drop for DB16 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, serde::Deserialize)] pub struct NZ16(pub core::num::NonZeroU64, pub [u64; 1]);
impl Default for NZ16 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 1]) } }
#[derive(Clone, serde::Deserialize)] pub struct DNZ16(pub core::num::NonZeroU64, pub [u64; 1]);
impl Default for DNZ16 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 1]) } }
impl Drop for DNZ16 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CN24(pub [u64; 3]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DN24(pub [u64; 3]);
impl Drop for DN24 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CB24(pub bool, pub [u64; 2]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DB24(pub bool, pub [u64; 2]);
impl Drop for DB24 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, serde::Deserialize)] pub struct NZ24(pub core::num::NonZeroU64, pub [u64; 2]);
impl Default for NZ24 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 2]) } }
#[derive(Clone, serde::Deserialize)] pub struct DNZ24(pub core::num::NonZeroU64, pub [u64; 2]);
impl Default for DNZ24 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 2]) } }
impl Drop for DNZ24 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CN32(pub [u64; 4]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DN32(pub [u64; 4]);
impl Drop for DN32 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CB32(pub bool, pub [u64; 3]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DB32(pub bool, pub [u64; 3]);
impl Drop for DB32 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, serde::Deserialize)] pub struct NZ32(pub core::num::NonZeroU64, pub [u64; 3]);
impl Default for NZ32 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 3]) } }
#[derive(Clone, serde::Deserialize)] pub struct DNZ32(pub core::num::NonZeroU64, pub [u64; 3]);
impl Default for DNZ32 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 3]) } }
impl Drop for DNZ32 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CN40(pub [u64; 5]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DN40(pub [u64; 5]);
impl Drop for DN40 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CB40(pub bool, pub [u64; 4]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DB40(pub bool, pub [u64; 4]);
impl Drop for DB40 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, serde::Deserialize)] pub struct NZ40(pub core::num::NonZeroU64, pub [u64; 4]);
impl Default for NZ40 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 4]) } }
#[derive(Clone, serde::Deserialize)] pub struct DNZ40(pub core::num::NonZeroU64, pub [u64; 4]);
impl Default for DNZ40 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 4]) } }
impl Drop for DNZ40 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CN48(pub [u64; 6]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DN48(pub [u64; 6]);
impl Drop for DN48 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CB48(pub bool, pub [u64; 5]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DB48(pub bool, pub [u64; 5]);
impl Drop for DB48 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, serde::Deserialize)] pub struct NZ48(pub core::num::NonZeroU64, pub [u64; 5]);
impl Default for NZ48 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 5]) } }
#[derive(Clone, serde::Deserialize)] pub struct DNZ48(pub core::num::NonZeroU64, pub [u64; 5]);
impl Default for DNZ48 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 5]) } }
impl Drop for DNZ48 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CN56(pub [u64; 7]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DN56(pub [u64; 7]);
impl Drop for DN56 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CB56(pub bool, pub [u64; 6]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DB56(pub bool, pub [u64; 6]);
impl Drop for DB56 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, serde::Deserialize)] pub struct NZ56(pub core::num::NonZeroU64, pub [u64; 6]);
impl Default for NZ56 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 6]) } }
#[derive(Clone, serde::Deserialize)] pub struct DNZ56(pub core::num::NonZeroU64, pub [u64; 6]);
impl Default for DNZ56 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 6]) } }
impl Drop for DNZ56 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CN64(pub [u64; 8]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DN64(pub [u64; 8]);
impl Drop for DN64 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CB64(pub bool, pub [u64; 7]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DB64(pub bool, pub [u64; 7]);
impl Drop for DB64 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, serde::Deserialize)] pub struct NZ64(pub core::num::NonZeroU64, pub [u64; 7]);
impl Default for NZ64 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 7]) } }
#[derive(Clone, serde::Deserialize)] pub struct DNZ64(pub core::num::NonZeroU64, pub [u64; 7]);
impl Default for DNZ64 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 7]) } }
impl Drop for DNZ64 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CN72(pub [u64; 9]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DN72(pub [u64; 9]);
impl Drop for DN72 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CB72(pub bool, pub [u64; 8]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DB72(pub bool, pub [u64; 8]);
impl Drop for DB72 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, serde::Deserialize)] pub struct NZ72(pub core::num::NonZeroU64, pub [u64; 8]);
impl Default for NZ72 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 8]) } }
#[derive(Clone, serde::Deserialize)] pub struct DNZ72(pub core::num::NonZeroU64, pub [u64; 8]);
impl Default for DNZ72 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 8]) } }
impl Drop for DNZ72 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CN80(pub [u64; 10]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DN80(pub [u64; 10]);
impl Drop for DN80 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CB80(pub bool, pub [u64; 9]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DB80(pub bool, pub [u64; 9]);
impl Drop for DB80 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, serde::Deserialize)] pub struct NZ80(pub core::num::NonZeroU64, pub [u64; 9]);
impl Default for NZ80 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 9]) } }
#[derive(Clone, serde::Deserialize)] pub struct DNZ80(pub core::num::NonZeroU64, pub [u64; 9]);
impl Default for DNZ80 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 9]) } }
impl Drop for DNZ80 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CN88(pub [u64; 11]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DN88(pub [u64; 11]);
impl Drop for DN88 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CB88(pub bool, pub [u64; 10]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DB88(pub bool, pub [u64; 10]);
impl Drop for DB88 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, serde::Deserialize)] pub struct NZ88(pub core::num::NonZeroU64, pub [u64; 10]);
impl Default for NZ88 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 10]) } }
#[derive(Clone, serde::Deserialize)] pub struct DNZ88(pub core::num::NonZeroU64, pub [u64; 10]);
impl Default for DNZ88 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 10]) } }
impl Drop for DNZ88 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CN96(pub [u64; 12]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DN96(pub [u64; 12]);
impl Drop for DN96 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CB96(pub bool, pub [u64; 11]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DB96(pub bool, pub [u64; 11]);
impl Drop for DB96 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, serde::Deserialize)] pub struct NZ96(pub core::num::NonZeroU64, pub [u64; 11]);
impl Default for NZ96 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 11]) } }
#[derive(Clone, serde::Deserialize)] pub struct DNZ96(pub core::num::NonZeroU64, pub [u64; 11]);
impl Default for DNZ96 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 11]) } }
impl Drop for DNZ96 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CN104(pub [u64; 13]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DN104(pub [u64; 13]);
impl Drop for DN104 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CB104(pub bool, pub [u64; 12]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DB104(pub bool, pub [u64; 12]);
impl Drop for DB104 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, serde::Deserialize)] pub struct NZ104(pub core::num::NonZeroU64, pub [u64; 12]);
impl Default for NZ104 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 12]) } }
#[derive(Clone, serde::Deserialize)] pub struct DNZ104(pub core::num::NonZeroU64, pub [u64; 12]);
impl Default for DNZ104 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 12]) } }
impl Drop for DNZ104 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CN112(pub [u64; 14]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DN112(pub [u64; 14]);
impl Drop for DN112 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CB112(pub bool, pub [u64; 13]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DB112(pub bool, pub [u64; 13]);
impl Drop for DB112 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, serde::Deserialize)] pub struct NZ112(pub core::num::NonZeroU64, pub [u64; 13]);
impl Default for NZ112 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 13]) } }
#[derive(Clone, serde::Deserialize)] pub struct DNZ112(pub core::num::NonZeroU64, pub [u64; 13]);
impl Default for DNZ112 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 13]) } }
impl Drop for DNZ112 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CN120(pub [u64; 15]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DN120(pub [u64; 15]);
impl Drop for DN120 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CB120(pub bool, pub [u64; 14]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DB120(pub bool, pub [u64; 14]);
impl Drop for DB120 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, serde::Deserialize)] pub struct NZ120(pub core::num::NonZeroU64, pub [u64; 14]);
impl Default for NZ120 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 14]) } }
#[derive(Clone, serde::Deserialize)] pub struct DNZ120(pub core::num::NonZeroU64, pub [u64; 14]);
impl Default for DNZ120 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 14]) } }
impl Drop for DNZ120 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CN128(pub [u64; 16]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DN128(pub [u64; 16]);
impl Drop for DN128 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CB128(pub bool, pub [u64; 15]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DB128(pub bool, pub [u64; 15]);
impl Drop for DB128 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, serde::Deserialize)] pub struct NZ128(pub core::num::NonZeroU64, pub [u64; 15]);
impl Default for NZ128 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 15]) } }
#[derive(Clone, serde::Deserialize)] pub struct DNZ128(pub core::num::NonZeroU64, pub [u64; 15]);
impl Default for DNZ128 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 15]) } }
impl Drop for DNZ128 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CN136(pub [u64; 17]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DN136(pub [u64; 17]);
impl Drop for DN136 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CB136(pub bool, pub [u64; 16]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DB136(pub bool, pub [u64; 16]);
impl Drop for DB136 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, serde::Deserialize)] pub struct NZ136(pub core::num::NonZeroU64, pub [u64; 16]);
impl Default for NZ136 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 16]) } }
#[derive(Clone, serde::Deserialize)] pub struct DNZ136(pub core::num::NonZeroU64, pub [u64; 16]);
impl Default for DNZ136 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 16]) } }
impl Drop for DNZ136 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CN144(pub [u64; 18]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DN144(pub [u64; 18]);
impl Drop for DN144 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CB144(pub bool, pub [u64; 17]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DB144(pub bool, pub [u64; 17]);
impl Drop for DB144 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, serde::Deserialize)] pub struct NZ144(pub core::num::NonZeroU64, pub [u64; 17]);
impl Default for NZ144 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 17]) } }
#[derive(Clone, serde::Deserialize)] pub struct DNZ144(pub core::num::NonZeroU64, pub [u64; 17]);
impl Default for DNZ144 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 17]) } }
impl Drop for DNZ144 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CN152(pub [u64; 19]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DN152(pub [u64; 19]);
impl Drop for DN152 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CB152(pub bool, pub [u64; 18]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DB152(pub bool, pub [u64; 18]);
impl Drop for DB152 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, serde::Deserialize)] pub struct NZ152(pub core::num::NonZeroU64, pub [u64; 18]);
impl Default for NZ152 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 18]) } }
#[derive(Clone, serde::Deserialize)] pub struct DNZ152(pub core::num::NonZeroU64, pub [u64; 18]);
impl Default for DNZ152 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 18]) } }
impl Drop for DNZ152 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CN160(pub [u64; 20]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DN160(pub [u64; 20]);
impl Drop for DN160 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CB160(pub bool, pub [u64; 19]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DB160(pub bool, pub [u64; 19]);
impl Drop for DB160 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, serde::Deserialize)] pub struct NZ160(pub core::num::NonZeroU64, pub [u64; 19]);
impl Default for NZ160 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 19]) } }
#[derive(Clone, serde::Deserialize)] pub struct DNZ160(pub core::num::NonZeroU64, pub [u64; 19]);
impl Default for DNZ160 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 19]) } }
impl Drop for DNZ160 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CN176(pub [u64; 22]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DN176(pub [u64; 22]);
impl Drop for DN176 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CB176(pub bool, pub [u64; 21]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DB176(pub bool, pub [u64; 21]);
impl Drop for DB176 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, serde::Deserialize)] pub struct NZ176(pub core::num::NonZeroU64, pub [u64; 21]);
impl Default for NZ176 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 21]) } }
#[derive(Clone, serde::Deserialize)] pub struct DNZ176(pub core::num::NonZeroU64, pub [u64; 21]);
impl Default for DNZ176 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 21]) } }
impl Drop for DNZ176 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CN184(pub [u64; 23]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DN184(pub [u64; 23]);
impl Drop for DN184 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CB184(pub bool, pub [u64; 22]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DB184(pub bool, pub [u64; 22]);
impl Drop for DB184 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, serde::Deserialize)] pub struct NZ184(pub core::num::NonZeroU64, pub [u64; 22]);
impl Default for NZ184 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 22]) } }
#[derive(Clone, serde::Deserialize)] pub struct DNZ184(pub core::num::NonZeroU64, pub [u64; 22]);
impl Default for DNZ184 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 22]) } }
impl Drop for DNZ184 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CN192(pub [u64; 24]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DN192(pub [u64; 24]);
impl Drop for DN192 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CB192(pub bool, pub [u64; 23]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DB192(pub bool, pub [u64; 23]);
impl Drop for DB192 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, serde::Deserialize)] pub struct NZ192(pub core::num::NonZeroU64, pub [u64; 23]);
impl Default for NZ192 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 23]) } }
#[derive(Clone, serde::Deserialize)] pub struct DNZ192(pub core::num::NonZeroU64, pub [u64; 23]);
impl Default for DNZ192 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 23]) } }
impl Drop for DNZ192 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CN200(pub [u64; 25]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DN200(pub [u64; 25]);
impl Drop for DN200 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CB200(pub bool, pub [u64; 24]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DB200(pub bool, pub [u64; 24]);
impl Drop for DB200 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, serde::Deserialize)] pub struct NZ200(pub core::num::NonZeroU64, pub [u64; 24]);
impl Default for NZ200 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 24]) } }
#[derive(Clone, serde::Deserialize)] pub struct DNZ200(pub core::num::NonZeroU64, pub [u64; 24]);
impl Default for DNZ200 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 24]) } }
impl Drop for DNZ200 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CN216(pub [u64; 27]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DN216(pub [u64; 27]);
impl Drop for DN216 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CB216(pub bool, pub [u64; 26]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DB216(pub bool, pub [u64; 26]);
impl Drop for DB216 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, serde::Deserialize)] pub struct NZ216(pub core::num::NonZeroU64, pub [u64; 26]);
impl Default for NZ216 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 26]) } }
#[derive(Clone, serde::Deserialize)] pub struct DNZ216(pub core::num::NonZeroU64, pub [u64; 26]);
impl Default for DNZ216 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 26]) } }
impl Drop for DNZ216 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CN224(pub [u64; 28]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DN224(pub [u64; 28]);
impl Drop for DN224 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CB224(pub bool, pub [u64; 27]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DB224(pub bool, pub [u64; 27]);
impl Drop for DB224 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, serde::Deserialize)] pub struct NZ224(pub core::num::NonZeroU64, pub [u64; 27]);
impl Default for NZ224 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 27]) } }
#[derive(Clone, serde::Deserialize)] pub struct DNZ224(pub core::num::NonZeroU64, pub [u64; 27]);
impl Default for DNZ224 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 27]) } }
impl Drop for DNZ224 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CN240(pub [u64; 30]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DN240(pub [u64; 30]);
impl Drop for DN240 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, serde::Deserialize)] pub struct CB240(pub bool, pub [u64; 29]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DB240(pub bool, pub [u64; 29]);
impl Drop for DB240 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, serde::Deserialize)] pub struct NZ240(pub core::num::NonZeroU64, pub [u64; 29]);
impl Default for NZ240 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 29]) } }
#[derive(Clone, serde::Deserialize)] pub struct DNZ240(pub core::num::NonZeroU64, pub [u64; 29]);
impl Default for DNZ240 { fn default() -> Self { Self(core::num::NonZeroU64::MIN, [0; 29]) } }
impl Drop for DNZ240 { #[inline(never)] fn drop(&mut self) { black_box(self); } }
pub fn run_all(s: &str, b: &[u8]) {
  drive::<u64, u64, RandomState>(s, b, 1, Default::default());
  drive::<u64, f64, RandomState>(s, b, 1, Default::default());
  drive::<u64, Option<u64>, RandomState>(s, b, 1, Default::default());
  drive::<u64, Option<f64>, RandomState>(s, b, 1, Default::default());
  drive::<u64, CN16, RandomState>(s, b, 1, Default::default());
  drive::<u64, CB16, RandomState>(s, b, 1, Default::default());
  drive::<u64, DN16, RandomState>(s, b, 1, Default::default());
  drive::<u64, DB16, RandomState>(s, b, 1, Default::default());
  drive::<u64, (u64, f64), RandomState>(s, b, 1, Default::default());
  drive::<u64, (f64, f64), RandomState>(s, b, 1, Default::default());
  drive::<u64, A1_20, RandomState>(s, b, 1, Default::default());
  drive::<u64, Option<u32>, RandomState>(s, b, 1, Default::default());
  drive::<u32, u64, RandomState>(s, b, 1, Default::default());
  drive::<u32, f64, RandomState>(s, b, 1, Default::default());
  drive::<u32, u32, RandomState>(s, b, 1, Default::default());
  drive::<u32, bool, RandomState>(s, b, 1, Default::default());
  drive::<u32, u8, RandomState>(s, b, 1, Default::default());
  drive::<u32, Option<u64>, RandomState>(s, b, 1, Default::default());
  drive::<K20, u8, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, bool, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, u32, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, u64, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, f64, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, Option<u64>, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, A1_20, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, A1_20B, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, A1_28, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, A1_28B, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, A1_32, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, A4_32, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, A4_32D, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, Option<A1_20>, RandomState>(s, b, Default::default(), Default::default());
  drive::<u64, u64, FxBuildHasher210>(s, b, 1, Default::default());
  drive::<u64, f64, FxBuildHasher210>(s, b, 1, Default::default());
  drive::<u64, Option<u64>, FxBuildHasher210>(s, b, 1, Default::default());
  drive::<u64, Option<f64>, FxBuildHasher210>(s, b, 1, Default::default());
  drive::<u64, CN16, FxBuildHasher210>(s, b, 1, Default::default());
  drive::<u64, CB16, FxBuildHasher210>(s, b, 1, Default::default());
  drive::<u64, DN16, FxBuildHasher210>(s, b, 1, Default::default());
  drive::<u64, DB16, FxBuildHasher210>(s, b, 1, Default::default());
  drive::<u64, (u64, f64), FxBuildHasher210>(s, b, 1, Default::default());
  drive::<u64, (f64, f64), FxBuildHasher210>(s, b, 1, Default::default());
  drive::<u64, A1_20, FxBuildHasher210>(s, b, 1, Default::default());
  drive::<u64, Option<u32>, FxBuildHasher210>(s, b, 1, Default::default());
  drive::<u32, u64, FxBuildHasher210>(s, b, 1, Default::default());
  drive::<u32, f64, FxBuildHasher210>(s, b, 1, Default::default());
  drive::<u32, u32, FxBuildHasher210>(s, b, 1, Default::default());
  drive::<u32, bool, FxBuildHasher210>(s, b, 1, Default::default());
  drive::<u32, u8, FxBuildHasher210>(s, b, 1, Default::default());
  drive::<u32, Option<u64>, FxBuildHasher210>(s, b, 1, Default::default());
  drive::<K20, u8, FxBuildHasher210>(s, b, Default::default(), Default::default());
  drive::<K20, bool, FxBuildHasher210>(s, b, Default::default(), Default::default());
  drive::<K20, u32, FxBuildHasher210>(s, b, Default::default(), Default::default());
  drive::<K20, u64, FxBuildHasher210>(s, b, Default::default(), Default::default());
  drive::<K20, f64, FxBuildHasher210>(s, b, Default::default(), Default::default());
  drive::<K20, Option<u64>, FxBuildHasher210>(s, b, Default::default(), Default::default());
  drive::<K20, A1_20, FxBuildHasher210>(s, b, Default::default(), Default::default());
  drive::<K20, A1_20B, FxBuildHasher210>(s, b, Default::default(), Default::default());
  drive::<K20, A1_28, FxBuildHasher210>(s, b, Default::default(), Default::default());
  drive::<K20, A1_28B, FxBuildHasher210>(s, b, Default::default(), Default::default());
  drive::<K20, A1_32, FxBuildHasher210>(s, b, Default::default(), Default::default());
  drive::<K20, A4_32, FxBuildHasher210>(s, b, Default::default(), Default::default());
  drive::<K20, A4_32D, FxBuildHasher210>(s, b, Default::default(), Default::default());
  drive::<K20, Option<A1_20>, FxBuildHasher210>(s, b, Default::default(), Default::default());
  drive::<u64, Option<CN16>, RandomState>(s, b, 1, None);
  drive::<u64, Option<DN16>, RandomState>(s, b, 1, None);
  drive::<u64, CN24, RandomState>(s, b, 1, Default::default());
  drive::<u64, DN24, RandomState>(s, b, 1, Default::default());
  drive::<u64, CB24, RandomState>(s, b, 1, Default::default());
  drive::<u64, DB24, RandomState>(s, b, 1, Default::default());
  drive::<u64, NZ24, RandomState>(s, b, 1, Default::default());
  drive::<u64, DNZ24, RandomState>(s, b, 1, Default::default());
  drive::<K20, CN8, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DN8, RandomState>(s, b, Default::default(), Default::default());
  drive::<u64, Option<CN24>, RandomState>(s, b, 1, None);
  drive::<u64, Option<DN24>, RandomState>(s, b, 1, None);
  drive::<u64, CN32, RandomState>(s, b, 1, Default::default());
  drive::<u64, DN32, RandomState>(s, b, 1, Default::default());
  drive::<u64, CB32, RandomState>(s, b, 1, Default::default());
  drive::<u64, DB32, RandomState>(s, b, 1, Default::default());
  drive::<u64, NZ32, RandomState>(s, b, 1, Default::default());
  drive::<u64, DNZ32, RandomState>(s, b, 1, Default::default());
  drive::<K20, CN16, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DN16, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, Option<CN8>, RandomState>(s, b, Default::default(), None);
  drive::<K20, Option<DN8>, RandomState>(s, b, Default::default(), None);
  drive::<K20, CB16, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DB16, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, NZ16, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DNZ16, RandomState>(s, b, Default::default(), Default::default());
  drive::<String, DB16, RandomState>(s, b, String::new(), Default::default());
  drive::<String, CN16, RandomState>(s, b, String::new(), Default::default());
  drive::<u64, Option<CN32>, RandomState>(s, b, 1, None);
  drive::<u64, Option<DN32>, RandomState>(s, b, 1, None);
  drive::<u64, CN40, RandomState>(s, b, 1, Default::default());
  drive::<u64, DN40, RandomState>(s, b, 1, Default::default());
  drive::<u64, CB40, RandomState>(s, b, 1, Default::default());
  drive::<u64, DB40, RandomState>(s, b, 1, Default::default());
  drive::<u64, NZ40, RandomState>(s, b, 1, Default::default());
  drive::<u64, DNZ40, RandomState>(s, b, 1, Default::default());
  drive::<K20, CN24, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DN24, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, Option<CN16>, RandomState>(s, b, Default::default(), None);
  drive::<K20, Option<DN16>, RandomState>(s, b, Default::default(), None);
  drive::<K20, CB24, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DB24, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, NZ24, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DNZ24, RandomState>(s, b, Default::default(), Default::default());
  drive::<String, DB24, RandomState>(s, b, String::new(), Default::default());
  drive::<String, CN24, RandomState>(s, b, String::new(), Default::default());
  drive::<u64, Option<CN40>, RandomState>(s, b, 1, None);
  drive::<u64, Option<DN40>, RandomState>(s, b, 1, None);
  drive::<u64, CN48, RandomState>(s, b, 1, Default::default());
  drive::<u64, DN48, RandomState>(s, b, 1, Default::default());
  drive::<u64, CB48, RandomState>(s, b, 1, Default::default());
  drive::<u64, DB48, RandomState>(s, b, 1, Default::default());
  drive::<u64, NZ48, RandomState>(s, b, 1, Default::default());
  drive::<u64, DNZ48, RandomState>(s, b, 1, Default::default());
  drive::<K20, CN32, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DN32, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, Option<CN24>, RandomState>(s, b, Default::default(), None);
  drive::<K20, Option<DN24>, RandomState>(s, b, Default::default(), None);
  drive::<K20, CB32, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DB32, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, NZ32, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DNZ32, RandomState>(s, b, Default::default(), Default::default());
  drive::<String, DB32, RandomState>(s, b, String::new(), Default::default());
  drive::<String, CN32, RandomState>(s, b, String::new(), Default::default());
  drive::<u64, Option<CN48>, RandomState>(s, b, 1, None);
  drive::<u64, Option<DN48>, RandomState>(s, b, 1, None);
  drive::<u64, CN56, RandomState>(s, b, 1, Default::default());
  drive::<u64, DN56, RandomState>(s, b, 1, Default::default());
  drive::<u64, CB56, RandomState>(s, b, 1, Default::default());
  drive::<u64, DB56, RandomState>(s, b, 1, Default::default());
  drive::<u64, NZ56, RandomState>(s, b, 1, Default::default());
  drive::<u64, DNZ56, RandomState>(s, b, 1, Default::default());
  drive::<K20, CN40, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DN40, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, Option<CN32>, RandomState>(s, b, Default::default(), None);
  drive::<K20, Option<DN32>, RandomState>(s, b, Default::default(), None);
  drive::<K20, CB40, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DB40, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, NZ40, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DNZ40, RandomState>(s, b, Default::default(), Default::default());
  drive::<String, DB40, RandomState>(s, b, String::new(), Default::default());
  drive::<String, CN40, RandomState>(s, b, String::new(), Default::default());
  drive::<u64, Option<CN72>, RandomState>(s, b, 1, None);
  drive::<u64, Option<DN72>, RandomState>(s, b, 1, None);
  drive::<u64, CN80, RandomState>(s, b, 1, Default::default());
  drive::<u64, DN80, RandomState>(s, b, 1, Default::default());
  drive::<u64, CB80, RandomState>(s, b, 1, Default::default());
  drive::<u64, DB80, RandomState>(s, b, 1, Default::default());
  drive::<u64, NZ80, RandomState>(s, b, 1, Default::default());
  drive::<u64, DNZ80, RandomState>(s, b, 1, Default::default());
  drive::<K20, CN64, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DN64, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, Option<CN56>, RandomState>(s, b, Default::default(), None);
  drive::<K20, Option<DN56>, RandomState>(s, b, Default::default(), None);
  drive::<K20, CB64, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DB64, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, NZ64, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DNZ64, RandomState>(s, b, Default::default(), Default::default());
  drive::<String, DB64, RandomState>(s, b, String::new(), Default::default());
  drive::<String, CN64, RandomState>(s, b, String::new(), Default::default());
  drive::<u64, Option<CN88>, RandomState>(s, b, 1, None);
  drive::<u64, Option<DN88>, RandomState>(s, b, 1, None);
  drive::<u64, CN96, RandomState>(s, b, 1, Default::default());
  drive::<u64, DN96, RandomState>(s, b, 1, Default::default());
  drive::<u64, CB96, RandomState>(s, b, 1, Default::default());
  drive::<u64, DB96, RandomState>(s, b, 1, Default::default());
  drive::<u64, NZ96, RandomState>(s, b, 1, Default::default());
  drive::<u64, DNZ96, RandomState>(s, b, 1, Default::default());
  drive::<K20, CN80, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DN80, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, Option<CN72>, RandomState>(s, b, Default::default(), None);
  drive::<K20, Option<DN72>, RandomState>(s, b, Default::default(), None);
  drive::<K20, CB80, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DB80, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, NZ80, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DNZ80, RandomState>(s, b, Default::default(), Default::default());
  drive::<String, DB80, RandomState>(s, b, String::new(), Default::default());
  drive::<String, CN80, RandomState>(s, b, String::new(), Default::default());
  drive::<u64, Option<CN96>, RandomState>(s, b, 1, None);
  drive::<u64, Option<DN96>, RandomState>(s, b, 1, None);
  drive::<u64, CN104, RandomState>(s, b, 1, Default::default());
  drive::<u64, DN104, RandomState>(s, b, 1, Default::default());
  drive::<u64, CB104, RandomState>(s, b, 1, Default::default());
  drive::<u64, DB104, RandomState>(s, b, 1, Default::default());
  drive::<u64, NZ104, RandomState>(s, b, 1, Default::default());
  drive::<u64, DNZ104, RandomState>(s, b, 1, Default::default());
  drive::<K20, CN88, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DN88, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, Option<CN80>, RandomState>(s, b, Default::default(), None);
  drive::<K20, Option<DN80>, RandomState>(s, b, Default::default(), None);
  drive::<K20, CB88, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DB88, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, NZ88, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DNZ88, RandomState>(s, b, Default::default(), Default::default());
  drive::<String, DB88, RandomState>(s, b, String::new(), Default::default());
  drive::<String, CN88, RandomState>(s, b, String::new(), Default::default());
  drive::<u64, Option<CN128>, RandomState>(s, b, 1, None);
  drive::<u64, Option<DN128>, RandomState>(s, b, 1, None);
  drive::<u64, CN136, RandomState>(s, b, 1, Default::default());
  drive::<u64, DN136, RandomState>(s, b, 1, Default::default());
  drive::<u64, CB136, RandomState>(s, b, 1, Default::default());
  drive::<u64, DB136, RandomState>(s, b, 1, Default::default());
  drive::<u64, NZ136, RandomState>(s, b, 1, Default::default());
  drive::<u64, DNZ136, RandomState>(s, b, 1, Default::default());
  drive::<K20, CN120, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DN120, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, Option<CN112>, RandomState>(s, b, Default::default(), None);
  drive::<K20, Option<DN112>, RandomState>(s, b, Default::default(), None);
  drive::<K20, CB120, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DB120, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, NZ120, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DNZ120, RandomState>(s, b, Default::default(), Default::default());
  drive::<String, DB120, RandomState>(s, b, String::new(), Default::default());
  drive::<String, CN120, RandomState>(s, b, String::new(), Default::default());
  drive::<u64, Option<CN136>, RandomState>(s, b, 1, None);
  drive::<u64, Option<DN136>, RandomState>(s, b, 1, None);
  drive::<u64, CN144, RandomState>(s, b, 1, Default::default());
  drive::<u64, DN144, RandomState>(s, b, 1, Default::default());
  drive::<u64, CB144, RandomState>(s, b, 1, Default::default());
  drive::<u64, DB144, RandomState>(s, b, 1, Default::default());
  drive::<u64, NZ144, RandomState>(s, b, 1, Default::default());
  drive::<u64, DNZ144, RandomState>(s, b, 1, Default::default());
  drive::<K20, CN128, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DN128, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, Option<CN120>, RandomState>(s, b, Default::default(), None);
  drive::<K20, Option<DN120>, RandomState>(s, b, Default::default(), None);
  drive::<K20, CB128, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DB128, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, NZ128, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DNZ128, RandomState>(s, b, Default::default(), Default::default());
  drive::<String, DB128, RandomState>(s, b, String::new(), Default::default());
  drive::<String, CN128, RandomState>(s, b, String::new(), Default::default());
  drive::<u64, CN176, RandomState>(s, b, 1, Default::default());
  drive::<u64, DN176, RandomState>(s, b, 1, Default::default());
  drive::<u64, CB176, RandomState>(s, b, 1, Default::default());
  drive::<u64, DB176, RandomState>(s, b, 1, Default::default());
  drive::<u64, NZ176, RandomState>(s, b, 1, Default::default());
  drive::<u64, DNZ176, RandomState>(s, b, 1, Default::default());
  drive::<K20, CN160, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DN160, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, Option<CN152>, RandomState>(s, b, Default::default(), None);
  drive::<K20, Option<DN152>, RandomState>(s, b, Default::default(), None);
  drive::<K20, CB160, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DB160, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, NZ160, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DNZ160, RandomState>(s, b, Default::default(), Default::default());
  drive::<String, DB160, RandomState>(s, b, String::new(), Default::default());
  drive::<String, CN160, RandomState>(s, b, String::new(), Default::default());
  drive::<u64, CN216, RandomState>(s, b, 1, Default::default());
  drive::<u64, DN216, RandomState>(s, b, 1, Default::default());
  drive::<u64, CB216, RandomState>(s, b, 1, Default::default());
  drive::<u64, DB216, RandomState>(s, b, 1, Default::default());
  drive::<u64, NZ216, RandomState>(s, b, 1, Default::default());
  drive::<u64, DNZ216, RandomState>(s, b, 1, Default::default());
  drive::<K20, CN200, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DN200, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, Option<CN192>, RandomState>(s, b, Default::default(), None);
  drive::<K20, Option<DN192>, RandomState>(s, b, Default::default(), None);
  drive::<K20, CB200, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DB200, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, NZ200, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DNZ200, RandomState>(s, b, Default::default(), Default::default());
  drive::<String, DB200, RandomState>(s, b, String::new(), Default::default());
  drive::<String, CN200, RandomState>(s, b, String::new(), Default::default());
  drive::<u64, CN240, RandomState>(s, b, 1, Default::default());
  drive::<u64, DN240, RandomState>(s, b, 1, Default::default());
  drive::<u64, CB240, RandomState>(s, b, 1, Default::default());
  drive::<u64, DB240, RandomState>(s, b, 1, Default::default());
  drive::<u64, NZ240, RandomState>(s, b, 1, Default::default());
  drive::<u64, DNZ240, RandomState>(s, b, 1, Default::default());
  drive::<K20, CN224, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DN224, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, Option<CN216>, RandomState>(s, b, Default::default(), None);
  drive::<K20, Option<DN216>, RandomState>(s, b, Default::default(), None);
  drive::<K20, CB224, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DB224, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, NZ224, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DNZ224, RandomState>(s, b, Default::default(), Default::default());
  drive::<String, u64, RandomState>(s, b, String::new(), Default::default());
  drive::<K16, u64, RandomState>(s, b, Default::default(), Default::default());
  drive::<K32, u64, RandomState>(s, b, Default::default(), Default::default());
  drive::<String, f64, RandomState>(s, b, String::new(), Default::default());
  drive::<K16, f64, RandomState>(s, b, Default::default(), Default::default());
  drive::<K32, f64, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, String, RandomState>(s, b, Default::default(), Default::default());
  drive::<String, String, RandomState>(s, b, String::new(), Default::default());
  drive::<K16, String, RandomState>(s, b, Default::default(), Default::default());
  drive::<K32, String, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, Vec<u8>, RandomState>(s, b, Default::default(), Default::default());
  drive::<String, Vec<u8>, RandomState>(s, b, String::new(), Default::default());
  drive::<K16, Vec<u8>, RandomState>(s, b, Default::default(), Default::default());
  drive::<K32, Vec<u8>, RandomState>(s, b, Default::default(), Default::default());
  drive::<String, Option<u64>, RandomState>(s, b, String::new(), Default::default());
  drive::<K16, Option<u64>, RandomState>(s, b, Default::default(), Default::default());
  drive::<K32, Option<u64>, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, Option<String>, RandomState>(s, b, Default::default(), Default::default());
  drive::<String, Option<String>, RandomState>(s, b, String::new(), Default::default());
  drive::<K16, Option<String>, RandomState>(s, b, Default::default(), Default::default());
  drive::<K32, Option<String>, RandomState>(s, b, Default::default(), Default::default());
  drive::<K16, CN16, RandomState>(s, b, Default::default(), Default::default());
  drive::<K32, CN16, RandomState>(s, b, Default::default(), Default::default());
  drive::<K16, DB24, RandomState>(s, b, Default::default(), Default::default());
  drive::<K32, DB24, RandomState>(s, b, Default::default(), Default::default());
  drive::<K16, DB32, RandomState>(s, b, Default::default(), Default::default());
  drive::<K32, DB32, RandomState>(s, b, Default::default(), Default::default());
  drive::<K16, DB40, RandomState>(s, b, Default::default(), Default::default());
  drive::<K32, DB40, RandomState>(s, b, Default::default(), Default::default());
  drive::<K24a4, A4_28, RandomState>(s, b, Default::default(), Default::default());
  drive::<u32, A4_20, RandomState>(s, b, 1, Default::default());
}
pub mod vn;
