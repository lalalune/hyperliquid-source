//! Containers of opaque stand-in records that drive unmodified rmp-serde 1.3.0 over a byte vector.
//! `Rec` serializers stay calls and `Key` serializers are inlined. Neither stands for a known node type: only
//! their layout and inlining reach the compared container bodies.
use serde::ser::{SerializeStruct, Serializer};
use serde::Serialize;
use std::collections::{btree_map, btree_set, vec_deque, BTreeMap, BTreeSet, VecDeque};

macro_rules! record {
    ($($(#[$doc:meta])* $n:ident, $($inline:meta)?;)*) => {$(
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $n<W, const N: usize, const G: u8>(pub [W; N]);
        impl<W: Serialize, const N: usize, const G: u8> Serialize for $n<W, N, G> {
            $(#[$inline])?
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                let mut t = s.serialize_struct("Record", N)?;
                for w in &self.0 {
                    t.serialize_field("f", w)?;
                }
                t.end()
            }
        }
    )*};
}
record! {
    /// N words of type W whose serializer stays a function of its own. G only makes types distinct.
    Rec,;
    /// The same, but its serializer is inlined into the generic element writer.
    Key, inline(always);
}

macro_rules! newtypes {
    ($($n:ident($t:ty)),*) => {$(#[derive(Clone, Copy, PartialEq, PartialOrd, Serialize)] pub struct $n(pub $t);)*};
}
newtypes!(U8(u8), U32(u32), U64(u64), V64(u64), F64(f64), Flag(bool));

/// A unit value.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Unit;

#[derive(Serialize)]
pub struct NameA<T>(pub T);
#[derive(Serialize)]
pub struct NameB<T>(pub T);

/// A map kept as a ring of pairs while small and as a tree when large, written as a list of pairs.
pub enum Small<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
pub enum SmallIter<'a, K, V> {
    Ring(vec_deque::Iter<'a, (K, V)>),
    Tree(btree_map::Iter<'a, K, V>),
}
impl<'a, K, V> Iterator for SmallIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            SmallIter::Ring(i) => i.next().map(|(k, v)| (k, v)),
            SmallIter::Tree(i) => i.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            SmallIter::Ring(i) => i.size_hint(),
            SmallIter::Tree(i) => i.size_hint(),
        }
    }
}
impl<K: Serialize, V: Serialize> Serialize for Small<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(match self {
            Small::Ring(d) => SmallIter::Ring(d.iter()),
            Small::Tree(t) => SmallIter::Tree(t.iter()),
        })
    }
}

/// A set with the same two representations.
pub enum SmallSet<K> {
    Ring(VecDeque<K>),
    Tree(BTreeSet<K>),
}
pub enum SetIter<'a, K> {
    Ring(vec_deque::Iter<'a, K>),
    Tree(btree_set::Iter<'a, K>),
}
impl<'a, K> Iterator for SetIter<'a, K> {
    type Item = &'a K;
    fn next(&mut self) -> Option<&'a K> {
        match self {
            SetIter::Ring(i) => i.next(),
            SetIter::Tree(i) => i.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            SetIter::Ring(i) => i.size_hint(),
            SetIter::Tree(i) => i.size_hint(),
        }
    }
}
impl<K: Serialize> Serialize for SmallSet<K> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(match self {
            SmallSet::Ring(d) => SetIter::Ring(d.iter()),
            SmallSet::Tree(t) => SetIter::Tree(t.iter()),
        })
    }
}

/// A tree map written as a list of pairs.
pub struct Pairs<K, V>(pub BTreeMap<K, V>);
impl<K: Serialize, V: Serialize> Serialize for Pairs<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(&self.0)
    }
}

/// Two fields beside a flattened record, so the fields pass through a map of unknown length.
#[derive(Serialize)]
pub struct Flat<T> {
    pub a: T,
    pub b: T,
    #[serde(flatten)]
    pub rest: Rest,
}
#[derive(Serialize, Default)]
pub struct Rest {
    pub x: u64,
    pub y: u64,
}
#[derive(Serialize)]
pub struct Pair<T> {
    pub a: T,
    pub b: T,
}

pub fn write<T: Serialize>(v: &T) {
    let _ = std::hint::black_box(rmp_serde::to_vec(v));
    let _ = std::hint::black_box(rmp_serde::to_vec_named(v));
}

/// Writes two values as plain fields only.
pub fn plain<T: Serialize>(new: fn() -> T) {
    write(std::hint::black_box(&Pair { a: new(), b: new() }));
}
/// Writes two values both as plain fields and beside a flattened record.
pub fn hosts<T: Serialize>(new: fn() -> T) {
    write(std::hint::black_box(&Pair { a: new(), b: new() }));
    write(std::hint::black_box(&Flat { a: new(), b: new(), rest: Rest::default() }));
}

pub type R<const N: usize, const G: u8 = 0> = Rec<u64, N, G>;
pub type D<const N: usize, const G: u8 = 0> = Rec<u32, N, G>;
pub type K<const N: usize, const G: u8 = 0> = Key<u64, N, G>;
pub type B<const N: usize, const G: u8 = 0> = Key<u8, N, G>;
pub type H<const G: u8 = 0> = Key<u8, 20, G>;
pub type RH<const G: u8 = 0> = Rec<u8, 20, G>;
pub type RB<const N: usize, const G: u8 = 0> = Rec<u8, N, G>;

pub fn small<K, V>() -> Small<K, V> {
    if std::hint::black_box(true) {
        Small::Ring(VecDeque::new())
    } else {
        Small::Tree(BTreeMap::new())
    }
}
pub fn set<K>() -> SmallSet<K> {
    if std::hint::black_box(true) {
        SmallSet::Ring(VecDeque::new())
    } else {
        SmallSet::Tree(BTreeSet::new())
    }
}
pub fn pairs<K, V>() -> Pairs<K, V> {
    Pairs(BTreeMap::new())
}

/// Each line names a host (plain or hosts), a container (small, set, pairs or list) and its item types.
#[macro_export]
macro_rules! cases {
    ($($host:ident $kind:ident $($t:ty),+;)*) => {$( $crate::$host($crate::$kind::<$($t),+>); )*};
}
pub fn list<T>() -> Vec<T> {
    Vec::new()
}
