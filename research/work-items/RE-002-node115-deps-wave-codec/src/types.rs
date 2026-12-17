//! Out-of-line payloads and generic containers shared by the codec probes.
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

#[cfg(not(test))]
#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

macro_rules! plain {
    ($name:ident, $word:ty, $put:ident) => {
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name<const N: usize>([$word; N]);
        impl<'de, const N: usize> Deserialize<'de> for $name<N> {
            #[inline(never)]
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                <$word>::deserialize(d).map(|v| Self([v; N]))
            }
        }
        impl<const N: usize> Serialize for $name<N> {
            #[inline(never)]
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.$put(self.0[0])
            }
        }
    };
}
plain!(Words, u64, serialize_u64);
plain!(Halves, u32, serialize_u32);
plain!(Octets, u8, serialize_u8);

/// Owned payload of `24 + 8 * N` bytes.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Owned<const N: usize>(String, [u64; N]);
impl<'de, const N: usize> Deserialize<'de> for Owned<N> {
    #[inline(never)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d).map(|v| Self(v, [0; N]))
    }
}
impl<const N: usize> Serialize for Owned<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

pub trait Both: Serialize + for<'de> Deserialize<'de> {}
impl<T: Serialize + for<'de> Deserialize<'de>> Both for T {}

#[derive(Serialize, Deserialize)]
pub struct Fields<T> {
    one: T,
    many: Vec<T>,
    ring: VecDeque<T>,
    named: BTreeMap<String, T>,
    numbered: BTreeMap<u64, T>,
    maybe: Option<T>,
    boxed: Box<T>,
    pair: (T, u64),
    pairs: Vec<(T, T)>,
    nested: Vec<Vec<T>>,
    by_name: HashMap<String, T>,
    by_number: HashMap<u64, T>,
}
#[derive(Serialize, Deserialize)]
pub struct Keyed<T: Ord + std::hash::Hash> {
    sorted: BTreeSet<T>,
    hashed: HashSet<T>,
    values: BTreeMap<T, u64>,
    lists: BTreeMap<T, Vec<T>>,
}
#[derive(Serialize, Deserialize)]
pub struct Wrap<T>(T);
#[derive(Serialize, Deserialize)]
pub struct Duo<T>(T, u64);
#[derive(Serialize, Deserialize)]
pub enum Variants<T> {
    Unit,
    One(T),
    Two(T, u64),
    Named { value: T, count: u64 },
    Many(Vec<T>),
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum Tagged<T> {
    Inner(Variants<T>),
    Named { value: T },
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "t", content = "c")]
pub enum Adjacent<T> {
    One(T),
    Many(Vec<T>),
}
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
pub enum Untagged<T> {
    Many(Vec<T>),
    One(T),
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Strict<T> {
    #[serde(skip_serializing_if = "Option::is_none")]
    maybe: Option<T>,
    #[serde(default = "Vec::new")]
    many: Vec<T>,
}
#[derive(Serialize, Deserialize)]
pub struct Flat<T> {
    count: u64,
    #[serde(flatten)]
    rest: BTreeMap<String, T>,
}
