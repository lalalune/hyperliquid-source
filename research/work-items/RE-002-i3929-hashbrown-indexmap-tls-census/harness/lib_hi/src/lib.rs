#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types)]
use hashbrown::{HashMap as HbMap, HashSet as HbSet};
use indexmap::{IndexMap, IndexSet};
use serde::de::{self, Deserializer, Error as DeError, Visitor};
use serde::{Deserialize, Serialize, Serializer};
use std::collections::{HashMap as StdMap, HashSet as StdSet};
use std::fmt;
use std::hash::{Hash, Hasher};

macro_rules! def_val_copy {
    ($name:ident, $n:literal) => {
        #[derive(Clone, Copy, PartialEq, Eq, Default)]
        #[repr(C)]
        pub struct $name(pub [u64; $n]);
        impl Hash for $name {
            #[inline(never)]
            fn hash<H: Hasher>(&self, state: &mut H) {
                for x in &self.0 {
                    std::hint::black_box(*x).hash(state);
                }
            }
        }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> Visitor<'de> for V {
                    type Value = $name;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str(stringify!($name))
                    }
                    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<$name, A::Error> {
                        let mut a = [0u64; $n];
                        for s in &mut a {
                            *s = seq.next_element::<u64>()?.unwrap_or(0);
                        }
                        if std::hint::black_box(a[0]) == 0xdead_beef {
                            return Err(A::Error::custom(format_args!("vc {}", a[0])));
                        }
                        Ok($name(a))
                    }
                }
                d.deserialize_struct(stringify!($name), &["a"], V)
            }
        }
        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                std::hint::black_box(self);
                s.serialize_u64(self.0[0])
            }
        }
    };
}

macro_rules! def_val_drop {
    ($name:ident, $n:literal) => {
        #[derive(Clone, PartialEq, Eq, Default)]
        #[repr(C)]
        pub struct $name {
            pub s: String,
            pub p: [u64; $n],
        }
        impl Hash for $name {
            #[inline(never)]
            fn hash<H: Hasher>(&self, state: &mut H) {
                self.s.hash(state);
                for x in &self.p {
                    std::hint::black_box(*x).hash(state);
                }
            }
        }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> Visitor<'de> for V {
                    type Value = $name;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str(stringify!($name))
                    }
                    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<$name, A::Error> {
                        let s = seq.next_element::<String>()?.unwrap_or_default();
                        let mut p = [0u64; $n];
                        for slot in &mut p {
                            *slot = seq.next_element::<u64>()?.unwrap_or(0);
                        }
                        if std::hint::black_box(s.len()) == 0x7fff_ffff {
                            return Err(A::Error::custom(format_args!("vd {}", s.len())));
                        }
                        Ok($name { s, p })
                    }
                }
                d.deserialize_struct(stringify!($name), &["s", "p"], V)
            }
        }
        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                std::hint::black_box(self);
                s.serialize_str(&self.s)
            }
        }
    };
}

def_val_copy!(Vc8, 1);
def_val_copy!(Vc16, 2);
def_val_copy!(Vc24, 3);
def_val_copy!(Vc32, 4);
def_val_copy!(Vc40, 5);
def_val_copy!(Vc48, 6);
def_val_copy!(Vc64, 8);
def_val_copy!(Vc80, 10);
def_val_copy!(Vc96, 12);
def_val_copy!(Vc128, 16);

def_val_drop!(Vd24, 0);
def_val_drop!(Vd32, 1);
def_val_drop!(Vd40, 2);
def_val_drop!(Vd48, 3);
def_val_drop!(Vd64, 5);
def_val_drop!(Vd80, 7);
def_val_drop!(Vd96, 9);
def_val_drop!(Vd128, 13);

#[inline(never)]
fn probe_map<K, V>(buf: &[u8])
where
    K: Hash + Eq + Default + Clone + for<'de> Deserialize<'de> + Serialize,
    V: Default + Clone + for<'de> Deserialize<'de> + Serialize,
{
    // StdMap (uses hashbrown 0.15.2 + RandomState TLS!)
    let _ = std::hint::black_box(rmp_serde::from_slice::<StdMap<K, V>>(buf));
    let _ = std::hint::black_box(serde_json::from_slice::<StdMap<K, V>>(buf));
    let mut sm: StdMap<K, V> = StdMap::new();
    sm.insert(K::default(), V::default());
    let _ = std::hint::black_box(rmp_serde::to_vec(&sm));
    let _ = std::hint::black_box(serde_json::to_vec(&sm));
    let sm2 = sm.clone();
    std::hint::black_box((sm, sm2));

    // IndexMap (uses hashbrown 0.15.2 + RandomState TLS!)
    let _ = std::hint::black_box(rmp_serde::from_slice::<IndexMap<K, V>>(buf));
    let _ = std::hint::black_box(serde_json::from_slice::<IndexMap<K, V>>(buf));
    let mut im: IndexMap<K, V> = IndexMap::new();
    im.insert(K::default(), V::default());
    let _ = std::hint::black_box(im.get_index_of(&K::default()));
    let _ = std::hint::black_box(rmp_serde::to_vec(&im));
    let _ = std::hint::black_box(serde_json::to_vec(&im));
    let im2 = im.clone();
    std::hint::black_box((im, im2));

    // Direct hashbrown::HashMap (foldhash)
    let mut hm: HbMap<K, V> = HbMap::new();
    hm.insert(K::default(), V::default());
    hm.reserve(8);
    let hm2 = hm.clone();
    std::hint::black_box((hm, hm2));
}

#[inline(never)]
fn probe_set<K>(buf: &[u8])
where
    K: Hash + Eq + Default + Clone + for<'de> Deserialize<'de> + Serialize,
{
    let _ = std::hint::black_box(rmp_serde::from_slice::<StdSet<K>>(buf));
    let _ = std::hint::black_box(serde_json::from_slice::<StdSet<K>>(buf));
    let _ = std::hint::black_box(rmp_serde::from_slice::<IndexSet<K>>(buf));
    let _ = std::hint::black_box(serde_json::from_slice::<IndexSet<K>>(buf));
    let mut hs: HbSet<K> = HbSet::new();
    hs.insert(K::default());
    hs.reserve(8);
    let hs2 = hs.clone();
    std::hint::black_box((hs, hs2));
}

pub fn exercise_all(buf: &[u8]) {
    // Sets across standard & opaque keys
    probe_set::<u8>(buf);
    probe_set::<u16>(buf);
    probe_set::<u32>(buf);
    probe_set::<u64>(buf);
    probe_set::<usize>(buf);
    probe_set::<i64>(buf);
    probe_set::<String>(buf);
    probe_set::<[u8; 20]>(buf);
    probe_set::<[u8; 32]>(buf);
    probe_set::<(u64, u64)>(buf);
    probe_set::<Vc8>(buf);
    probe_set::<Vc16>(buf);
    probe_set::<Vc24>(buf);
    probe_set::<Vc32>(buf);
    probe_set::<Vd24>(buf);
    probe_set::<Vd32>(buf);

    // Maps: String keys x value sizes
    probe_map::<String, ()>(buf);
    probe_map::<String, bool>(buf);
    probe_map::<String, u32>(buf);
    probe_map::<String, u64>(buf);
    probe_map::<String, usize>(buf);
    probe_map::<String, String>(buf);
    probe_map::<String, Vec<u8>>(buf);
    probe_map::<String, Vc8>(buf);
    probe_map::<String, Vc16>(buf);
    probe_map::<String, Vc24>(buf);
    probe_map::<String, Vc32>(buf);
    probe_map::<String, Vc40>(buf);
    probe_map::<String, Vc48>(buf);
    probe_map::<String, Vc64>(buf);
    probe_map::<String, Vc80>(buf);
    probe_map::<String, Vc96>(buf);
    probe_map::<String, Vc128>(buf);
    probe_map::<String, Vd24>(buf);
    probe_map::<String, Vd32>(buf);
    probe_map::<String, Vd48>(buf);
    probe_map::<String, Vd64>(buf);
    probe_map::<String, Vd96>(buf);
    probe_map::<String, Vd128>(buf);

    // Maps: u64 / usize / u32 / [u8; 20] / [u8; 32] / opaque keys x common values
    probe_map::<u64, u64>(buf);
    probe_map::<u64, String>(buf);
    probe_map::<u64, Vc16>(buf);
    probe_map::<u64, Vc24>(buf);
    probe_map::<u64, Vc32>(buf);
    probe_map::<u64, Vc48>(buf);
    probe_map::<u64, Vc64>(buf);
    probe_map::<u64, Vd24>(buf);
    probe_map::<u64, Vd32>(buf);
    probe_map::<u64, Vd48>(buf);
    probe_map::<u64, Vd64>(buf);
    probe_map::<usize, usize>(buf);
    probe_map::<usize, Vc24>(buf);
    probe_map::<usize, Vc32>(buf);
    probe_map::<usize, Vd32>(buf);
    probe_map::<u32, u64>(buf);
    probe_map::<u32, Vc16>(buf);
    probe_map::<u32, Vc32>(buf);
    probe_map::<[u8; 20], u64>(buf);
    probe_map::<[u8; 20], Vc32>(buf);
    probe_map::<[u8; 20], Vd32>(buf);
    probe_map::<[u8; 32], u64>(buf);
    probe_map::<[u8; 32], Vc32>(buf);
    probe_map::<[u8; 32], Vd32>(buf);
    probe_map::<Vc8, Vc8>(buf);
    probe_map::<Vc8, Vc16>(buf);
    probe_map::<Vc8, Vc32>(buf);
    probe_map::<Vc8, Vd24>(buf);
    probe_map::<Vc16, Vc16>(buf);
    probe_map::<Vc16, Vc32>(buf);
    probe_map::<Vc24, Vc24>(buf);
    probe_map::<Vc24, Vc32>(buf);
    probe_map::<Vc32, Vc32>(buf);
}
