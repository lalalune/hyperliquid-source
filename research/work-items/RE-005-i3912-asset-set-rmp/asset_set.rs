use serde::Serializer;
use std::{collections::BTreeSet, hint::black_box};
#[derive(serde::Serialize, Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
struct Asset(u32);
type Set = BTreeSet<Asset>;
fn owned(s: &Set, name: &'static str) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    let mut w = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    w.serialize_newtype_struct(name, s)?;
    Ok(w.into_inner())
}
fn borrowed(
    s: &Set,
    name: &'static str,
    dst: &mut Vec<u8>,
) -> Result<(), rmp_serde::encode::Error> {
    let mut w = rmp_serde::Serializer::new(dst).with_struct_map();
    w.serialize_newtype_struct(name, s)
}
fn first(s: &Set) -> Option<&Asset> {
    s.iter().next()
}
fn main() {
    black_box(other::sum as fn(&Set) -> _);
    black_box(other::copy as fn(&Set) -> _);
    black_box(other::write as fn(&mut _, _) -> _);
    black_box(other::next as fn(&mut std::collections::btree_set::Iter<'_, Asset>) -> _);
    black_box(owned as fn(&_, _) -> _);
    black_box(borrowed as fn(&_, _, &mut _) -> _);
    black_box(first as fn(&Set) -> Option<&Asset>);
}
mod other {
    pub fn sum(s: &Set) -> u32 {
        s.iter().map(|a| a.0).sum()
    }
    pub fn copy(s: &Set) -> Vec<Asset> {
        s.iter().copied().collect()
    }
    use super::*;
    use serde::ser::SerializeSeq;
    pub fn next(it: &mut std::collections::btree_set::Iter<'_, Asset>) -> Option<Asset> {
        it.next().copied()
    }
    pub fn write(w: &mut Vec<u8>, x: u64) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        let mut a = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
        let mut b = rmp_serde::Serializer::new(w).with_struct_map();
        for n in [None, Some(x as usize)] {
            let mut u = a.serialize_seq(n)?;
            let mut v = b.serialize_seq(n)?;
            u.serialize_element(&x)?;
            v.serialize_element(&x)?;
            u.end()?;
            v.end()?;
        }
        Ok(a.into_inner())
    }
}
#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
