use rayon::prelude::*;
use std::collections::LinkedList;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Address = [u8; 20];
#[repr(C)]
pub struct Detail([u64; 4], Vec<u8>, [u64; 11]);
#[repr(C)]
pub struct Data(Vec<Detail>, [u64; 11]);
#[repr(C)]
pub struct Row(Address, Data);
const _: () = assert!(size_of::<Row>() == 136 && size_of::<Detail>() == 144);
#[repr(C)]
pub struct Value([u64; 15]);
#[repr(C)]
pub struct State {
    prefix: [u64; 12],
    entries: indexmap::IndexMap<Address, Value>,
    project: fn(&Address, &State, Param, Option<&Value>) -> Data,
}
use std::mem::MaybeUninit;
#[repr(C, align(8))]
pub struct Param {
    kind: MaybeUninit<u32>,
    data: [u32; 3],
}
impl Param {
    fn owned(mut self) -> Self {
        self.kind.write(1);
        self
    }
}

#[inline(never)]
fn lookup<'a>(entries: &'a indexmap::IndexMap<Address, Value>, key: &Address) -> Option<&'a Value> {
    entries.get(key)
}
#[inline(never)]
fn row(key: &Address, state: &State, p: Param, v: Option<&Value>) -> Data {
    (state.project)(key, state, p, v)
}
static DEFAULT: std::sync::LazyLock<Value> = std::sync::LazyLock::new(|| Value([0; 15]));
#[unsafe(no_mangle)]
pub fn project(v: Vec<Address>, ctx: &[u32; 3], state: &State) -> LinkedList<Vec<Row>> {
    Addresses(v)
        .map(move |a| {
            let p = Param {
                kind: MaybeUninit::uninit(),
                data: *ctx,
            };
            let value = {
                let key = a;
                lookup(&state.entries, &key).unwrap_or(&DEFAULT)
            };
            let d = {
                let key = a;
                row(&key, state, p.owned(), Some(value))
            };
            Row(a, d)
        })
        .collect_vec_list()
}
use rayon::iter::plumbing::{
    Producer, ProducerCallback, UnindexedConsumer, bridge_producer_consumer,
};
struct Addresses(Vec<Address>);
struct Join<C> {
    len: usize,
    consumer: C,
}
impl<C: UnindexedConsumer<Address>> ProducerCallback<Address> for Join<C> {
    type Output = C::Result;
    fn callback<P: Producer<Item = Address>>(self, p: P) -> Self::Output {
        bridge_producer_consumer(self.len, p, self.consumer)
    }
}
impl ParallelIterator for Addresses {
    type Item = Address;
    #[inline(never)]
    fn drive_unindexed<C: UnindexedConsumer<Address>>(self, c: C) -> C::Result {
        let len = self.0.len();
        self.0
            .into_par_iter()
            .with_producer(Join { len, consumer: c })
    }
    fn opt_len(&self) -> Option<usize> {
        Some(self.0.len())
    }
}
#[unsafe(no_mangle)]
pub fn drain_keys(
    v: &mut Vec<Address>,
    start: usize,
    end: usize,
    f: fn(Address) -> Data,
) -> Vec<Row> {
    v.par_drain(start..end).map(|a| Row(a, f(a))).collect()
}
#[unsafe(no_mangle)]
pub fn release_keys(drain: rayon::vec::Drain<'_, Address>) {
    drop(drain)
}
