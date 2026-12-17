
use indexmap::IndexMap;
use serde::de::{Deserialize, DeserializeOwned, Deserializer, Error, SeqAccess, Visitor};
use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::{BuildHasher, Hash};
use std::hint::black_box;
use std::marker::PhantomData;

pub struct MapVisitor<K, V, S = RandomState>(PhantomData<(K, V, S)>);
#[inline]
fn cautious_cap<T>(hint: Option<usize>) -> usize {
    const MAX_PREALLOC_BYTES: usize = 1024 * 1024;
    let sz = core::mem::size_of::<T>();
    if sz == 0 { 0 } else { core::cmp::min(hint.unwrap_or(0), MAX_PREALLOC_BYTES / sz) }
}
impl<'de, K, V, S> Visitor<'de> for MapVisitor<K, V, S>
where K: Deserialize<'de> + Eq + Hash, V: Deserialize<'de>, S: BuildHasher + Default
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
where K: Deserialize<'de> + Eq + Hash, V: Deserialize<'de>, S: BuildHasher + Default
{
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_seq(MapVisitor(PhantomData)).map(DupMap)
    }
}
#[derive(Clone, Default, serde::Deserialize)] pub struct DropGuard;
impl Drop for DropGuard { #[inline(never)] fn drop(&mut self) { black_box(self); } }
#[derive(Clone, Default, PartialEq, Eq, Hash, serde::Deserialize)] pub struct K20(pub [u8; 20]);
#[derive(Clone, Default, PartialEq, Eq, Hash, serde::Deserialize)] pub struct K32(pub [u8; 32]);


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

#[derive(Clone, Default, serde::Deserialize)] pub struct VG24(pub Vec<u8>, pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VS24(pub Vec<u8>);
#[derive(Clone, Default, serde::Deserialize)] pub struct VG32(pub Vec<u8>, pub [u64; 1], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VS32(pub Vec<u8>, pub [u64; 1]);
#[derive(Clone, Default, serde::Deserialize)] pub struct VP32(pub [u64; 1], pub Vec<u8>, pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct CE32(pub [u64; 3], pub bool, pub [u8; 7]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DE32(pub [u64; 3], pub bool, pub [u8; 7], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VG40(pub Vec<u8>, pub [u64; 2], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VS40(pub Vec<u8>, pub [u64; 2]);
#[derive(Clone, Default, serde::Deserialize)] pub struct VP40(pub [u64; 2], pub Vec<u8>, pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct CE40(pub [u64; 4], pub bool, pub [u8; 7]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DE40(pub [u64; 4], pub bool, pub [u8; 7], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VG48(pub Vec<u8>, pub [u64; 3], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VS48(pub Vec<u8>, pub [u64; 3]);
#[derive(Clone, Default, serde::Deserialize)] pub struct VP48(pub [u64; 3], pub Vec<u8>, pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct CE48(pub [u64; 5], pub bool, pub [u8; 7]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DE48(pub [u64; 5], pub bool, pub [u8; 7], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VG56(pub Vec<u8>, pub [u64; 4], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VS56(pub Vec<u8>, pub [u64; 4]);
#[derive(Clone, Default, serde::Deserialize)] pub struct VP56(pub [u64; 4], pub Vec<u8>, pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct CE56(pub [u64; 6], pub bool, pub [u8; 7]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DE56(pub [u64; 6], pub bool, pub [u8; 7], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VG64(pub Vec<u8>, pub [u64; 5], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VS64(pub Vec<u8>, pub [u64; 5]);
#[derive(Clone, Default, serde::Deserialize)] pub struct VP64(pub [u64; 5], pub Vec<u8>, pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct CE64(pub [u64; 7], pub bool, pub [u8; 7]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DE64(pub [u64; 7], pub bool, pub [u8; 7], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VG80(pub Vec<u8>, pub [u64; 7], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VS80(pub Vec<u8>, pub [u64; 7]);
#[derive(Clone, Default, serde::Deserialize)] pub struct VP80(pub [u64; 7], pub Vec<u8>, pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct CE80(pub [u64; 9], pub bool, pub [u8; 7]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DE80(pub [u64; 9], pub bool, pub [u8; 7], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VG88(pub Vec<u8>, pub [u64; 8], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VS88(pub Vec<u8>, pub [u64; 8]);
#[derive(Clone, Default, serde::Deserialize)] pub struct VP88(pub [u64; 8], pub Vec<u8>, pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct CE88(pub [u64; 10], pub bool, pub [u8; 7]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DE88(pub [u64; 10], pub bool, pub [u8; 7], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VG96(pub Vec<u8>, pub [u64; 9], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VS96(pub Vec<u8>, pub [u64; 9]);
#[derive(Clone, Default, serde::Deserialize)] pub struct VP96(pub [u64; 9], pub Vec<u8>, pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct CE96(pub [u64; 11], pub bool, pub [u8; 7]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DE96(pub [u64; 11], pub bool, pub [u8; 7], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VG104(pub Vec<u8>, pub [u64; 10], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VS104(pub Vec<u8>, pub [u64; 10]);
#[derive(Clone, Default, serde::Deserialize)] pub struct VP104(pub [u64; 10], pub Vec<u8>, pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct CE104(pub [u64; 12], pub bool, pub [u8; 7]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DE104(pub [u64; 12], pub bool, pub [u8; 7], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VG120(pub Vec<u8>, pub [u64; 12], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VS120(pub Vec<u8>, pub [u64; 12]);
#[derive(Clone, Default, serde::Deserialize)] pub struct VP120(pub [u64; 12], pub Vec<u8>, pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct CE120(pub [u64; 14], pub bool, pub [u8; 7]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DE120(pub [u64; 14], pub bool, pub [u8; 7], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VG128(pub Vec<u8>, pub [u64; 13], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VS128(pub Vec<u8>, pub [u64; 13]);
#[derive(Clone, Default, serde::Deserialize)] pub struct VP128(pub [u64; 13], pub Vec<u8>, pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct CE128(pub [u64; 15], pub bool, pub [u8; 7]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DE128(pub [u64; 15], pub bool, pub [u8; 7], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VG136(pub Vec<u8>, pub [u64; 14], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VS136(pub Vec<u8>, pub [u64; 14]);
#[derive(Clone, Default, serde::Deserialize)] pub struct VP136(pub [u64; 14], pub Vec<u8>, pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct CE136(pub [u64; 16], pub bool, pub [u8; 7]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DE136(pub [u64; 16], pub bool, pub [u8; 7], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VG144(pub Vec<u8>, pub [u64; 15], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VS144(pub Vec<u8>, pub [u64; 15]);
#[derive(Clone, Default, serde::Deserialize)] pub struct VP144(pub [u64; 15], pub Vec<u8>, pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct CE144(pub [u64; 17], pub bool, pub [u8; 7]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DE144(pub [u64; 17], pub bool, pub [u8; 7], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VG152(pub Vec<u8>, pub [u64; 16], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VS152(pub Vec<u8>, pub [u64; 16]);
#[derive(Clone, Default, serde::Deserialize)] pub struct VP152(pub [u64; 16], pub Vec<u8>, pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct CE152(pub [u64; 18], pub bool, pub [u8; 7]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DE152(pub [u64; 18], pub bool, pub [u8; 7], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VG160(pub Vec<u8>, pub [u64; 17], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VS160(pub Vec<u8>, pub [u64; 17]);
#[derive(Clone, Default, serde::Deserialize)] pub struct VP160(pub [u64; 17], pub Vec<u8>, pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct CE160(pub [u64; 19], pub bool, pub [u8; 7]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DE160(pub [u64; 19], pub bool, pub [u8; 7], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VG176(pub Vec<u8>, pub [u64; 19], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VS176(pub Vec<u8>, pub [u64; 19]);
#[derive(Clone, Default, serde::Deserialize)] pub struct VP176(pub [u64; 19], pub Vec<u8>, pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct CE176(pub [u64; 21], pub bool, pub [u8; 7]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DE176(pub [u64; 21], pub bool, pub [u8; 7], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VG184(pub Vec<u8>, pub [u64; 20], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VS184(pub Vec<u8>, pub [u64; 20]);
#[derive(Clone, Default, serde::Deserialize)] pub struct VP184(pub [u64; 20], pub Vec<u8>, pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct CE184(pub [u64; 22], pub bool, pub [u8; 7]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DE184(pub [u64; 22], pub bool, pub [u8; 7], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VG200(pub Vec<u8>, pub [u64; 22], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VS200(pub Vec<u8>, pub [u64; 22]);
#[derive(Clone, Default, serde::Deserialize)] pub struct VP200(pub [u64; 22], pub Vec<u8>, pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct CE200(pub [u64; 24], pub bool, pub [u8; 7]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DE200(pub [u64; 24], pub bool, pub [u8; 7], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VG216(pub Vec<u8>, pub [u64; 24], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VS216(pub Vec<u8>, pub [u64; 24]);
#[derive(Clone, Default, serde::Deserialize)] pub struct VP216(pub [u64; 24], pub Vec<u8>, pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct CE216(pub [u64; 26], pub bool, pub [u8; 7]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DE216(pub [u64; 26], pub bool, pub [u8; 7], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VG224(pub Vec<u8>, pub [u64; 25], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VS224(pub Vec<u8>, pub [u64; 25]);
#[derive(Clone, Default, serde::Deserialize)] pub struct VP224(pub [u64; 25], pub Vec<u8>, pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct CE224(pub [u64; 27], pub bool, pub [u8; 7]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DE224(pub [u64; 27], pub bool, pub [u8; 7], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VG240(pub Vec<u8>, pub [u64; 27], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct VS240(pub Vec<u8>, pub [u64; 27]);
#[derive(Clone, Default, serde::Deserialize)] pub struct VP240(pub [u64; 27], pub Vec<u8>, pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct CE240(pub [u64; 29], pub bool, pub [u8; 7]);
#[derive(Clone, Default, serde::Deserialize)] pub struct DE240(pub [u64; 29], pub bool, pub [u8; 7], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct V20D(pub [u8; 20], pub DropGuard);
#[derive(Clone, Default, serde::Deserialize)] pub struct V16a1(pub [u8; 16]);
#[derive(Clone, Default, serde::Deserialize)] pub struct V24a1(pub [u8; 24]);
#[derive(Clone, Default, serde::Deserialize)] pub struct V32a1(pub [u8; 32]);
pub fn run_all(s: &str, b: &[u8]) {
  drive::<u64, VG24, RandomState>(s, b, 1, Default::default());
  drive::<u64, VS24, RandomState>(s, b, 1, Default::default());
  drive::<u64, VG32, RandomState>(s, b, 1, Default::default());
  drive::<u64, VS32, RandomState>(s, b, 1, Default::default());
  drive::<u64, VP32, RandomState>(s, b, 1, Default::default());
  drive::<u64, CE32, RandomState>(s, b, 1, Default::default());
  drive::<u64, DE32, RandomState>(s, b, 1, Default::default());
  drive::<u64, VG40, RandomState>(s, b, 1, Default::default());
  drive::<u64, VS40, RandomState>(s, b, 1, Default::default());
  drive::<u64, VP40, RandomState>(s, b, 1, Default::default());
  drive::<u64, CE40, RandomState>(s, b, 1, Default::default());
  drive::<u64, DE40, RandomState>(s, b, 1, Default::default());
  drive::<K20, VG24, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, VS24, RandomState>(s, b, Default::default(), Default::default());
  drive::<String, VG24, RandomState>(s, b, String::new(), Default::default());
  drive::<u64, VG48, RandomState>(s, b, 1, Default::default());
  drive::<u64, VS48, RandomState>(s, b, 1, Default::default());
  drive::<u64, VP48, RandomState>(s, b, 1, Default::default());
  drive::<u64, CE48, RandomState>(s, b, 1, Default::default());
  drive::<u64, DE48, RandomState>(s, b, 1, Default::default());
  drive::<K20, VG32, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, VS32, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, VP32, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, CE32, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DE32, RandomState>(s, b, Default::default(), Default::default());
  drive::<String, VG32, RandomState>(s, b, String::new(), Default::default());
  drive::<u64, VG56, RandomState>(s, b, 1, Default::default());
  drive::<u64, VS56, RandomState>(s, b, 1, Default::default());
  drive::<u64, VP56, RandomState>(s, b, 1, Default::default());
  drive::<u64, CE56, RandomState>(s, b, 1, Default::default());
  drive::<u64, DE56, RandomState>(s, b, 1, Default::default());
  drive::<K20, VG40, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, VS40, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, VP40, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, CE40, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DE40, RandomState>(s, b, Default::default(), Default::default());
  drive::<String, VG40, RandomState>(s, b, String::new(), Default::default());
  drive::<u64, VG80, RandomState>(s, b, 1, Default::default());
  drive::<u64, VS80, RandomState>(s, b, 1, Default::default());
  drive::<u64, VP80, RandomState>(s, b, 1, Default::default());
  drive::<u64, CE80, RandomState>(s, b, 1, Default::default());
  drive::<u64, DE80, RandomState>(s, b, 1, Default::default());
  drive::<K20, VG64, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, VS64, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, VP64, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, CE64, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DE64, RandomState>(s, b, Default::default(), Default::default());
  drive::<String, VG64, RandomState>(s, b, String::new(), Default::default());
  drive::<u64, VG96, RandomState>(s, b, 1, Default::default());
  drive::<u64, VS96, RandomState>(s, b, 1, Default::default());
  drive::<u64, VP96, RandomState>(s, b, 1, Default::default());
  drive::<u64, CE96, RandomState>(s, b, 1, Default::default());
  drive::<u64, DE96, RandomState>(s, b, 1, Default::default());
  drive::<K20, VG80, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, VS80, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, VP80, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, CE80, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DE80, RandomState>(s, b, Default::default(), Default::default());
  drive::<String, VG80, RandomState>(s, b, String::new(), Default::default());
  drive::<u64, VG104, RandomState>(s, b, 1, Default::default());
  drive::<u64, VS104, RandomState>(s, b, 1, Default::default());
  drive::<u64, VP104, RandomState>(s, b, 1, Default::default());
  drive::<u64, CE104, RandomState>(s, b, 1, Default::default());
  drive::<u64, DE104, RandomState>(s, b, 1, Default::default());
  drive::<K20, VG88, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, VS88, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, VP88, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, CE88, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DE88, RandomState>(s, b, Default::default(), Default::default());
  drive::<String, VG88, RandomState>(s, b, String::new(), Default::default());
  drive::<u64, VG136, RandomState>(s, b, 1, Default::default());
  drive::<u64, VS136, RandomState>(s, b, 1, Default::default());
  drive::<u64, VP136, RandomState>(s, b, 1, Default::default());
  drive::<u64, CE136, RandomState>(s, b, 1, Default::default());
  drive::<u64, DE136, RandomState>(s, b, 1, Default::default());
  drive::<K20, VG120, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, VS120, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, VP120, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, CE120, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DE120, RandomState>(s, b, Default::default(), Default::default());
  drive::<String, VG120, RandomState>(s, b, String::new(), Default::default());
  drive::<u64, VG144, RandomState>(s, b, 1, Default::default());
  drive::<u64, VS144, RandomState>(s, b, 1, Default::default());
  drive::<u64, VP144, RandomState>(s, b, 1, Default::default());
  drive::<u64, CE144, RandomState>(s, b, 1, Default::default());
  drive::<u64, DE144, RandomState>(s, b, 1, Default::default());
  drive::<K20, VG128, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, VS128, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, VP128, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, CE128, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DE128, RandomState>(s, b, Default::default(), Default::default());
  drive::<String, VG128, RandomState>(s, b, String::new(), Default::default());
  drive::<u64, VG176, RandomState>(s, b, 1, Default::default());
  drive::<u64, VS176, RandomState>(s, b, 1, Default::default());
  drive::<u64, VP176, RandomState>(s, b, 1, Default::default());
  drive::<u64, CE176, RandomState>(s, b, 1, Default::default());
  drive::<u64, DE176, RandomState>(s, b, 1, Default::default());
  drive::<K20, VG160, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, VS160, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, VP160, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, CE160, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DE160, RandomState>(s, b, Default::default(), Default::default());
  drive::<String, VG160, RandomState>(s, b, String::new(), Default::default());
  drive::<u64, VG216, RandomState>(s, b, 1, Default::default());
  drive::<u64, VS216, RandomState>(s, b, 1, Default::default());
  drive::<u64, VP216, RandomState>(s, b, 1, Default::default());
  drive::<u64, CE216, RandomState>(s, b, 1, Default::default());
  drive::<u64, DE216, RandomState>(s, b, 1, Default::default());
  drive::<K20, VG200, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, VS200, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, VP200, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, CE200, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DE200, RandomState>(s, b, Default::default(), Default::default());
  drive::<String, VG200, RandomState>(s, b, String::new(), Default::default());
  drive::<u64, VG240, RandomState>(s, b, 1, Default::default());
  drive::<u64, VS240, RandomState>(s, b, 1, Default::default());
  drive::<u64, VP240, RandomState>(s, b, 1, Default::default());
  drive::<u64, CE240, RandomState>(s, b, 1, Default::default());
  drive::<u64, DE240, RandomState>(s, b, 1, Default::default());
  drive::<K20, VG224, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, VS224, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, VP224, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, CE224, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, DE224, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, V20D, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, V16a1, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, V24a1, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, V32a1, RandomState>(s, b, Default::default(), Default::default());
  drive::<K20, Option<[u8; 20]>, RandomState>(s, b, Default::default(), Default::default());
}
