//! Book user state written through a wire form. Layout model for node #115.
use l1map_ser::L1Map;
use serde::Serialize;
use std::collections::{BTreeSet, VecDeque};

pub type Event = ([u64; 16], [u64; 9]);
pub type Legacy = ([u64; 16], [u64; 11]);

/// One user's book state. The market parameter only makes the code generic, as the two node copies suggest.
pub struct User<M> { pub b: BTreeSet<u64>, pub r: VecDeque<u64>, pub u: L1Map<u64, Event>, pub m: std::marker::PhantomData<M> }

#[derive(Serialize)]
#[allow(non_snake_case)]
pub struct Wire<M> { pub b: BTreeSet<u64>, pub r: VecDeque<u64>, pub U: Option<L1Map<u64, Legacy>>, pub u: L1Map<u64, Event>, #[serde(skip)] pub m: std::marker::PhantomData<M> }

impl<M> Clone for User<M> {
    #[inline(never)]
    fn clone(&self) -> Self { std::hint::black_box(self); std::hint::black_box(User { b: BTreeSet::new(), r: VecDeque::new(), u: L1Map::Small(VecDeque::new()), m: self.m }) }
}
impl<M> From<User<M>> for Wire<M> {
    #[inline(never)]
    fn from(x: User<M>) -> Self {
        let old = std::hint::black_box(None);
        Wire { b: x.b, r: x.r, U: old, u: x.u, m: x.m }
    }
}
impl<M> Serialize for User<M> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { Wire::from(self.clone()).serialize(s) }
}
#[derive(Serialize)]
pub struct Row<M> { pub a: u64, pub u: User<M>, pub v: L1Map<u64, Event>, pub w: BTreeSet<u64>, pub x: VecDeque<u64> }
#[inline(never)] pub fn owned<T: Serialize>(v: &T) -> Vec<u8> { let mut s = rmp_serde::Serializer::new(Vec::new()); v.serialize(&mut s).unwrap(); s.into_inner() }
#[inline(never)] pub fn pretty<T: Serialize>(v: &T) -> Vec<u8> { let mut w = Vec::new(); serde_json::to_writer_pretty(&mut w, v).unwrap(); w }
#[inline(never)] pub fn tovec<T: Serialize>(v: &T) -> Vec<u8> { rmp_serde::to_vec_named(v).unwrap() }
