// SPDX-License-Identifier: MIT
#![allow(dead_code)]
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
type Address = [u8; 20];
type Key = (u64, bool);
type Value = [u64; 4];
type ResultMap = BTreeMap<Address, Value>;
type Row = (Address, Value);
#[repr(C)]
pub struct Owner {
    entries: Vec<[u64; 19]>,
    gap: [u64; 19],
    keys: BTreeMap<Address, ()>,
    other: [u64; 3],
    full: bool,
}
#[repr(C)]
pub struct Context<'a>(&'a Owner, usize, usize);
#[repr(C)]
struct Filter<'a>(&'a u64, &'a bool, usize, usize);
#[repr(C)]
struct Scan<'a>(&'a [[u64; 19]], &'a Filter<'a>);
#[repr(C)]
struct Task<'a>(Vec<&'a Address>, &'a Owner, Filter<'a>);
enum Rows {
    Ring(VecDeque<Row>),
    Tree(ResultMap),
}
enum Iter {
    Ring(vec_deque::IntoIter<Row>),
    Tree(btree_map::IntoIter<Address, Value>),
}
extern "Rust" {
    fn scan_impl(x: Scan) -> Holder;
    fn collect_impl(x: Task) -> ResultMap;
    fn reduce_impl(x: Owned) -> ResultMap;
}
#[inline(never)]
fn scan(x: Scan) -> Holder {
    unsafe { scan_impl(x) }
}
#[inline(never)]
fn collect(x: Task) -> ResultMap {
    unsafe { collect_impl(x) }
}
#[inline(never)]
fn reduce(x: Owned) -> ResultMap {
    unsafe { reduce_impl(x) }
}
#[inline(never)]
fn gather(s: btree_map::Keys<'_, Address, ()>) -> Vec<&Address> {
    s.collect()
}
#[no_mangle]
pub fn project(cx: &&Context, item: &&Key) -> (Key, ResultMap) {
    let cx = *cx;
    let (id, side) = **item;
    let owner = cx.0;
    finish(
        &id,
        &side,
        if owner.full {
            let xs = {
                let mut f = Filter(&id, &side, 0, 0);
                (f.2, f.3) = (cx.1, cx.2);
                scan(Scan(&owner.entries, &f))
            };
            reduce(convert(xs.0))
        } else {
            collect(Task(
                refs(&owner.keys),
                owner,
                Filter(&id, &side, cx.1, cx.2),
            ))
        },
    )
}

fn convert(xs: Rows) -> Owned {
    Owned(match xs {
        Rows::Ring(v) => Iter::Ring(v.into_iter()),
        Rows::Tree(t) => Iter::Tree(t.into_iter()),
    })
}
struct Holder(Rows);
struct Owned(Iter);
fn refs(k: &BTreeMap<Address, ()>) -> Vec<&Address> {
    gather(k.keys())
}

fn finish(i: &u64, b: &bool, m: ResultMap) -> (Key, ResultMap) {
    ((*i, *b), m)
}
