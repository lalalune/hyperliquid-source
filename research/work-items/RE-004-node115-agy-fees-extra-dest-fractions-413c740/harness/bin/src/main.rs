mod alloc_shim;
use serde::{Serialize, Serializer, ser::SerializeTuple};
use std::collections::{BTreeMap, VecDeque, btree_map};
use std::hint::black_box;

pub struct User([u8; 20]);
impl Serialize for User {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        impl_serde::serialize::serialize_raw(&mut [0; 42], &self.0, s)
    }
}

#[repr(align(8))]
#[derive(Clone, Copy, Serialize)]
pub struct Frac {
    pub a: u8,
    pub b: u8,
    pub c: u8,
    pub d: u8,
    pub e: u8,
    pub f: u8,
    pub g: u8,
    pub h: u8,
}

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub enum L1Iter<'a, K, V> {
    Small(std::collections::vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}
impl<'a, K, V> Iterator for L1Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(i) => i.next().map(|(k, v)| (k, v)),
            Self::Large(i) => next_tree(i),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(i) => i.size_hint(),
            Self::Large(i) => i.size_hint(),
        }
    }
}
impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn iter(&self) -> L1Iter<'_, K, V> {
        match self {
            Self::Small(d) => L1Iter::Small(d.iter()),
            Self::Large(m) => L1Iter::Large(m.iter()),
        }
    }
}

#[inline(never)]
fn next_tree<'a, K, V>(i: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
    i.next()
}

struct RefMap<K, V>(L1Map<K, V>);
struct RefPair<'a, K, V>(&'a K, &'a V);
impl<K: Serialize, V: Serialize> Serialize for RefPair<'_, K, V> {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut t = match s.serialize_tuple(2) {
            Ok(t) => t,
            Err(e) => return Err(e),
        };
        t.serialize_element(self.0)?;
        t.serialize_element(self.1)?;
        t.end()
    }
}
struct RefIter<'a, K, V>(L1Iter<'a, K, V>);
impl<'a, K, V> Iterator for RefIter<'a, K, V> {
    type Item = RefPair<'a, K, V>;
    #[inline(always)]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next().map(|(k, v)| RefPair(k, v))
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.0 {
            L1Iter::Small(i) => i.size_hint(),
            L1Iter::Large(i) => i.size_hint(),
        }
    }
}
impl<K: Serialize, V: Serialize> Serialize for RefMap<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(RefIter(self.0.iter()))
    }
}

struct Visible<T>(T);
impl<T: Serialize> Serialize for Visible<T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        black_box(
            <S::SerializeTuple as SerializeTuple>::serialize_element::<T>
                as fn(&mut S::SerializeTuple, &T) -> Result<(), S::Error>,
        );
        black_box(
            <S::SerializeTuple as SerializeTuple>::end
                as fn(S::SerializeTuple) -> Result<S::Ok, S::Error>,
        );
        self.0.serialize(s)
    }
}

#[derive(Serialize)]
pub struct Holder {
    extra_destination_fractions: RefMap<User, Frac>,
    keep_u: Vec<Visible<User>>,
    keep_f: Vec<Visible<Frac>>,
}

#[inline(never)]
fn save_holder(h: &Holder) -> Vec<u8> {
    rmp_serde::to_vec_named(h).unwrap_or_default()
}

fn main() {
    black_box(save_holder as fn(&Holder) -> Vec<u8>);
}
