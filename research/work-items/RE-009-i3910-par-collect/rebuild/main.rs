//! RE-009 #3910 probe (MIT): rayon 1.10.0 Vec<T>::from_par_iter over IndexMap::par_iter().filter_map(F).
//! Stand-in types: 80-byte row enum (two dataless variants plus one with a byte Vec and a Vec of
//! 88-byte items), IndexMap<[u8; 20], [u64; 8]> buckets of 0x60 bytes. Names are inferred.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use indexmap::IndexMap;
use rayon::prelude::*;
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Address(pub [u8; 20]);
#[derive(Debug)]
pub struct Entry(pub [u64; 8]);
const _: () = assert!(std::mem::size_of::<Out>() == 80);
#[derive(Debug)]
pub enum Item {
    Keys(Vec<[u8; 32]>),
    Other(Option<std::collections::BTreeSet<[u8; 32]>>, [u64; 7]),
}
#[derive(Debug)]
pub enum Out {
    Skip,
    Empty,
    Full { head: [u64; 3], data: Vec<u8>, items: Vec<Item>, tail: u64 },
}
pub struct State {
    pub a: IndexMap<Address, Entry>,
    pub b: IndexMap<Address, Entry>,
}

#[inline(never)]
pub fn pick(st: &State, k: &Address, v: &Entry) -> Option<Out> {
    if black_box(v.0[0]) == 0 { return None; }
    Some(Out::Full { head: [st.a.len() as u64; 3], data: black_box(k.0.to_vec()), items: Vec::new(), tail: 1 })
}
#[inline(never)]
pub fn pick2(st: &State, k: &Address, v: &Entry) -> Option<Out> {
    if black_box(v.0[1]) == 0 { return None; }
    Some(Out::Full { head: [st.b.len() as u64; 3], data: black_box(k.0.to_vec()), items: Vec::new(), tail: 2 })
}

#[inline(never)]
pub fn build_a(st: &State, sink: &mut Vec<String>) -> usize {
    let rows: Vec<Out> = st.a.par_iter().filter_map(|(k, v)| pick(st, k, v)).collect();
    let mut total = 0usize;
    for r in rows.iter() {
        sink.push(format!("{:?}", r));
        total += 1;
    }
    finish(rows, sink);
    total
}
#[inline(never)]
pub fn finish(rows: Vec<Out>, sink: &mut Vec<String>) { sink.push(format!("{}", rows.len())); black_box(rows); }
#[inline(never)]
pub fn build_b(st: &State) -> Vec<Out> {
    st.b.par_iter().filter_map(|(k, v)| pick2(st, k, v)).collect()
}

fn main() {
    let st: State = black_box(State { a: IndexMap::new(), b: IndexMap::new() });
    let mut sink = Vec::new(); let x = vec![0u8; build_a(&st, &mut sink)];
    let y = build_b(&st);
    println!("{} {}", x.len(), y.len());
}
