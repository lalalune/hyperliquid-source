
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


#[inline(never)] pub fn div_inl<K: Eq + Hash + Clone, V: Clone, S: BuildHasher + Default>(m: &mut IndexMap<K, V, S>, k: K, v: V) {
    let _ = black_box(m.contains_key(&k));
    let _ = black_box(m.get(&k));
    let _ = black_box(m.get_full(&k));
    let _ = black_box(m.get_mut(&k));
    let _ = black_box(m.insert_full(k.clone(), v.clone()));
    let _ = black_box(m.swap_remove(&k));
    let _ = black_box(m.shift_remove(&k));
    let _ = black_box(m.insert(k, v));
}
#[inline(never)] pub fn drive<K, V, S>(s: &str, b: &[u8], k: K, v: V)
where K: DeserializeOwned + Eq + Hash + Clone, V: DeserializeOwned + Clone, S: BuildHasher + Default
{
    let _ = black_box(serde_json::from_str::<DupMap<K, V, S>>(s));
    let _ = black_box(serde_json::from_slice::<DupMap<K, V, S>>(b));
    let _ = black_box(rmp_serde::from_slice::<DupMap<K, V, S>>(b));
    let mut m: IndexMap<K, V, S> = IndexMap::with_hasher(S::default());
    div_inl(&mut m, k, v);
    let _ = black_box(m);
}



// Stand-in layout types (#115 visitors at 0x2b5d5d0 and 0x2b5f7b0): a 20-byte key and a 200-byte plain value
// whose u32 at +8 is never zero (the Option niche the node tests) followed by 188 bytes of plain data.
#[derive(Clone, Default, PartialEq, Eq, Hash, serde::Deserialize)] pub struct K20(pub [u8; 20]);
#[derive(Clone, serde::Deserialize)] pub struct VA(pub u64, pub core::num::NonZeroU32, pub [u32; 32], pub [u32; 15]);
impl Default for VA { fn default() -> Self { Self(0, core::num::NonZeroU32::MIN, [0; 32], [0; 15]) } }
// Two more instances with the same layout (repr(C) and byte-array forms). With only one instance in the crate
// the codegen-unit split changes and next_element is inlined into the visitor (804 bytes instead of 839).
#[derive(Clone, serde::Deserialize)] #[repr(C)] pub struct VB(pub u64, pub core::num::NonZeroU32, pub [u32; 32], pub [u32; 15]);
impl Default for VB { fn default() -> Self { Self(0, core::num::NonZeroU32::MIN, [0; 32], [0; 15]) } }
#[derive(Clone, serde::Deserialize)] #[repr(C)] pub struct VC(pub u64, pub core::num::NonZeroU32, pub [u8; 32], pub [u8; 32], pub [u8; 32], pub [u8; 32], pub [u8; 32], pub [u8; 28]);
impl Default for VC { fn default() -> Self { Self(0, core::num::NonZeroU32::MIN, [0; 32], [0; 32], [0; 32], [0; 32], [0; 32], [0; 28]) } }
pub fn run_all(s: &str, b: &[u8]) {
  drive::<K20, VA, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, VB, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, VC, RandomState>(s, b, Default::default(), Default::default());
}
