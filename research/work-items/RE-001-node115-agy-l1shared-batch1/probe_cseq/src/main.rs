#![forbid(unsafe_code)]
#![allow(dead_code)]
use serde::{Serialize, Serializer};
use std::collections::{btree_map, BTreeMap, VecDeque};
use std::fs::File;
use std::hint::black_box;
use std::io::BufWriter;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

#[inline(never)]
fn tree_next<'a, K, V>(it: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
    it.next()
}

pub struct Slices<'a, T> {
    front: std::slice::Iter<'a, T>,
    back: std::slice::Iter<'a, T>,
}

impl<'a, T> Iterator for Slices<'a, T> {
    type Item = &'a T;
    fn next(&mut self) -> Option<&'a T> {
        match self.front.next() {
            Some(v) => Some(v),
            None => {
                std::mem::swap(&mut self.front, &mut self.back);
                self.front.next()
            }
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = self.front.len().wrapping_add(self.back.len());
        (n, Some(n))
    }
}

pub enum Entries<'a, K, V> {
    Small(Slices<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for Entries<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(it) => it.next().map(|(k, v)| (k, v)),
            Self::Large(it) => tree_next(it),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(it) => it.size_hint(),
            Self::Large(it) => it.size_hint(),
        }
    }
}

impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let it = match self {
            L1Map::Small(e) => Entries::Small({
                let (front, back) = e.as_slices();
                Slices {
                    front: front.iter(),
                    back: back.iter(),
                }
            }),
            L1Map::Large(e) => Entries::Large(e.iter()),
        };
        s.collect_seq(it)
    }
}

#[derive(Serialize)]
pub enum NoVoter {}

#[inline(never)]
pub fn ser_owned<T: Serialize>(v: &T) -> Vec<u8> {
    let mut s = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    let _ = v.serialize(&mut s);
    s.into_inner()
}

#[inline(never)]
pub fn ser_bufw<T: Serialize>(v: &T, out: &mut BufWriter<File>) {
    let mut s = rmp_serde::Serializer::new(out).with_struct_map();
    let _ = v.serialize(&mut s);
}

pub mod unknown {
    use serde::{ser::SerializeMap, Serialize, Serializer};
    use std::fs::File;
    use std::io::BufWriter;
    pub struct Partial(pub u64);
    impl Serialize for Partial {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            let mut m = s.serialize_map(None)?;
            if self.0 > 3 {
                m.serialize_entry("k", &self.0)?;
            }
            m.end()
        }
    }
    #[inline(never)]
    pub fn run(p: &Partial, f: &mut BufWriter<File>) {
        let _ = super::ser_owned(p);
        super::ser_bufw(p, f);
    }
}

fn main() {
    let m: L1Map<NoVoter, ()> = L1Map::Small(VecDeque::new());
    let m2: L1Map<NoVoter, u64> = L1Map::Small(VecDeque::new());
    if black_box(false) {
        let mut f = BufWriter::new(File::open("/dev/null").unwrap());
        unknown::run(&unknown::Partial(5), &mut f);
        let _ = ser_owned(&unknown::Partial(6));
        ser_bufw(&unknown::Partial(6), &mut f);
        let _ = ser_owned(&m);
        ser_bufw(&m, &mut f);
        let _ = ser_owned(&m2);
        ser_bufw(&m2, &mut f);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_novoter_maps_encode_as_fixarray_zero() {
        for m in [
            L1Map::<NoVoter, ()>::Small(VecDeque::new()),
            L1Map::<NoVoter, ()>::Large(BTreeMap::new()),
        ] {
            assert_eq!(ser_owned(&m), vec![0x90]);
        }
    }

    #[test]
    fn slices_iterates_wrapped_ring_in_order() {
        let mut dq = VecDeque::with_capacity(8);
        for i in 0..6u32 {
            dq.push_back(i);
        }
        for _ in 0..4 {
            dq.pop_front();
        }
        for i in 6..10u32 {
            dq.push_back(i);
        }
        let (front, back) = dq.as_slices();
        assert!(!front.is_empty() && !back.is_empty());
        let s = Slices {
            front: front.iter(),
            back: back.iter(),
        };
        assert_eq!(s.size_hint(), (6, Some(6)));
        let got: Vec<u32> = s.copied().collect();
        assert_eq!(got, vec![4, 5, 6, 7, 8, 9]);
    }
}
