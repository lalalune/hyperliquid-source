#![allow(dead_code)]
use model::*;
use std::{
    panic::Location,
    sync::{Arc, LazyLock},
};
include!("alloc.rs");
#[repr(C)]
pub struct Store([u64; 11], std::cell::UnsafeCell<[u64; 90]>);
#[repr(C)]
pub struct Stores(Arc<Store>, Arc<Store>);
pub struct Site(&'static str, u32);
pub struct Query<'a>(&'a Store, &'a Digest, &'a Site);
extern "Rust" {
    fn next(
        lock: &std::cell::UnsafeCell<[u64; 90]>,
        q: Query<'_>,
        mode: bool,
        loc: &Location<'_>,
    ) -> Option<Header>;
    fn lookup(
        lock: &std::cell::UnsafeCell<[u64; 90]>,
        q: Query<'_>,
        mode: bool,
        loc: &Location<'_>,
    ) -> Option<Header>;
    fn encoded(row: &Row) -> usize;
    fn report();
}
#[track_caller]
#[inline(never)]
fn read<const FIRST: bool>(
    lock: &std::cell::UnsafeCell<[u64; 90]>,
    q: Query<'_>,
    mode: bool,
) -> Option<Header> {
    if FIRST {
        unsafe { lookup(lock, q, mode, Location::caller()) }
    } else {
        unsafe { next(lock, q, mode, Location::caller()) }
    }
}
#[inline(always)]
#[track_caller]
fn get<const FIRST: bool>(stores: &Stores, key: &Digest, line: u32) -> Option<Header> {
    let store = &*stores.1;
    let site = Site("node/src/consensus/rpc.rs", line);
    read::<FIRST>(&store.1, Query(store, key, &site), false)
}
#[repr(C)]
pub struct Requests<'a>(pub std::slice::Iter<'a, Digest>, pub &'a Stores);
#[inline(always)]
fn first(stores: &Stores, key: &Digest) -> Option<Header> {
    get::<true>(stores, key, 129)
}
impl Iterator for Requests<'_> {
    type Item = Option<Bytes>;
    #[inline(always)]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next().map(|k| {
            let store = &self.1 .0 .0;
            let site = Site(file!(), line!() + 1);
            find(&self.1 .0 .1, (store, k, &site), cfg!(wrong_flag))
        })
    }
}
extern "Rust" {
    fn find_impl(
        trace: &std::cell::UnsafeCell<[u64; 90]>,
        args: (&[u64; 11], &Digest, &Site),
        flag: bool,
        caller: &Location<'_>,
    ) -> Option<Bytes>;
}
#[inline(always)]
fn following(stores: &Stores, key: &Digest) -> Option<Header> {
    get::<false>(stores, key, 155)
}
#[inline(never)]
fn cost(row: &Row) -> usize {
    unsafe { encoded(row) }
}
static TRACE: LazyLock<[u64; 3]> = LazyLock::new(|| {
    unsafe { report() };
    [0; 3]
});
#[inline(always)]
fn trace() {
    LazyLock::force(&TRACE);
}
#[no_mangle]
pub fn batch(stores: &Stores, query: (Digest, u64)) -> Option<Vec<Row>> {
    let bound = query.1;
    let key = query.0;
    let mut header = first(stores, &key)?;
    let mut rows = Vec::new();
    let mut sum = 0usize;
    loop {
        let height = match &header.parent {
            Parent::Qc(q) => q.rounds[2],
            Parent::Tc { tc, .. } => tc.round,
        };
        if height.saturating_add(1) <= bound && !rows.is_empty() {
            break;
        }
        let items = Requests(header.transactions.iter(), stores).collect::<Option<Vec<_>>>()?;
        let key = match &header.parent {
            Parent::Qc(q) => q.block,
            Parent::Tc { tc, extra } => extra.as_ref().unwrap_or(&tc.high_qc).block,
        };
        let row = Row(header, items);
        let charge = cost(&row);
        // Compare the checked and saturating paths, as in RE-012 frame read.
        let (total, overflow) = sum.overflowing_add(charge);
        sum = if cfg!(simple_add) || overflow {
            sum.saturating_add(charge)
        } else {
            total
        };
        if sum
            > if cfg!(wrong_limit) {
                19999999
            } else {
                20000000
            }
        {
            trace();
            break;
        }
        rows.push(row);
        if rows.len() >= if cfg!(wrong_count) { 299 } else { 300 } {
            trace();
            break;
        }
        header = match following(stores, &key) {
            Some(h) => h,
            None if key == [0; size_of::<Digest>()] => break,
            None => return None,
        };
    }
    Some(rows)
}
#[no_mangle]
pub fn keep() {
    std::hint::black_box((
        std::ptr::drop_in_place::<[Row]> as *const (),
        read::<true> as *const (),
        read::<false> as *const (),
        cost as *const (),
        std::ptr::drop_in_place::<Row> as *const (),
        std::ptr::drop_in_place::<Header> as *const (),
        std::ptr::drop_in_place::<Parent> as *const (),
        std::ptr::drop_in_place::<Vec<Row>> as *const (),
    ));
}
#[inline(never)]
#[track_caller]
pub fn find(
    trace: &std::cell::UnsafeCell<[u64; 90]>,
    args: (&[u64; 11], &Digest, &Site),
    flag: bool,
) -> Option<Bytes> {
    unsafe { find_impl(trace, args, flag, Location::caller()) }
}
#[no_mangle]
pub fn reserve(v: &mut Vec<u8>, n: usize) {
    v.reserve(n)
}
#[no_mangle]
pub fn retain() {
    std::hint::black_box(find as *const ());
}
