// SPDX-License-Identifier: MIT
//! RE-004 #3908 node #115 0x4479a20. Account input selection only.
#![allow(dead_code)]
// The two bytes are forwarded. The second may be payload padding in the
// original ABI. Tests give it an initialized value, without interpreting it.
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
type Key = [u8; 20];
type Row = [u64; 6];
type Flags = (u8, u8);
// The selector forwards the output pointer. Only tests inspect its words.
pub struct Output([u64; 3]);
#[repr(C)]
pub struct Owner {
    a: [u64; 12],
    users: Users,
    gap: [u64; 13],
    active: BTreeMap<Key, ()>,
    touched: BTreeMap<Key, ()>,
    mode: bool,
    pad: [u8; 7],
    ctx: u64,
}
#[repr(C)]
struct Task<'a>(Vec<&'a Key>, &'a Users, &'a Flags, &'a u64, &'a Owner);
#[repr(C)]
struct Options<'a>(&'a Flags, &'a u64, &'a Owner);
#[repr(C)]
struct All<'a>(&'a [[u64; 19]], &'a Options<'a>);
// Storage and iterator projections for the result of the full scan.
enum Rows {
    Ring(VecDeque<Row>),
    Tree(BTreeMap<Key, [u64; 3]>),
}
enum Iter {
    Ring(vec_deque::IntoIter<Row>),
    Tree(btree_map::IntoIter<Key, [u64; 3]>),
}
type Tail = Option<std::vec::IntoIter<Row>>;
#[repr(C)]
struct Flatten(Owned, Tail, Tail);
#[cfg(test)]
use tests::*;
#[cfg(not(test))]
extern "Rust" {
    fn out_explicit(t: Task) -> Output;
    fn out_active(t: Task) -> Output;
    fn out_map(a: All) -> Holder;
    fn out_consume(f: Flatten) -> Output;
}
#[cfg_attr(not(test), no_mangle)]
pub fn choose_accounts(
    o: &Owner,
    a: u8,
    b: u8,
    keys: Option<&BTreeMap<Key, ()>>,
    all: bool,
) -> Output {
    let u = &o.users;
    let ctx = &o.ctx;
    let flags = (a, b);
    if let Some(s) = keys {
        explicit(Task(refs(s), u, &flags, ctx, o))
    } else if !all && !o.mode {
        active(Task(refs(&o.active), u, &flags, ctx, o))
    } else {
        let conf = Options(&flags, ctx, o);

        let it = map(All(u.entries.as_slice(), &conf)).0.into_iter();
        consume(Flatten(it, None, None))
    }
}

#[inline(never)]
fn explicit(x: Task) -> Output {
    unsafe { out_explicit(x) }
}

#[inline(never)]
fn active(x: Task) -> Output {
    unsafe { out_active(x) }
}

#[inline(never)]
fn map(x: All) -> Holder {
    unsafe { out_map(x) }
}

#[inline(never)]
fn consume(x: Flatten) -> Output {
    unsafe { out_consume(x) }
}
#[inline(never)]
fn gather(s: btree_map::Keys<'_, Key, ()>) -> Vec<&Key> {
    s.collect()
}

fn refs(k: &BTreeMap<Key, ()>) -> Vec<&Key> {
    gather(k.keys())
}

fn to_iter(xs: Rows) -> Owned {
    Owned(match xs {
        Rows::Ring(r) => Iter::Ring(r.into_iter()),
        Rows::Tree(t) => Iter::Tree(tree_iter(t)),
    })
}

struct Holder(Rows);

impl Rows {
    fn into_iter(self) -> Owned {
        to_iter(self)
    }
}
fn tree_iter(t: BTreeMap<Key, [u64; 3]>) -> btree_map::IntoIter<Key, [u64; 3]> {
    t.into_iter()
}
struct Owned(Iter);
#[repr(C)]
struct Users {
    entries: Vec<[u64; 19]>,
    tail: [u64; 6],
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner(mode: bool) -> Owner {
        Owner {
            a: [0; 12],
            users: Users {
                entries: vec![[1; 19], [2; 19]],
                tail: [0; 6],
            },
            gap: [0; 13],
            active: [([8; 20], ()), ([3; 20], ())].into_iter().collect(),
            touched: [([7; 20], ())].into_iter().collect(),
            mode,
            pad: [0; 7],
            ctx: 88,
        }
    }

    // Record the selected input with an ordered checksum of small test keys.
    fn task(t: Task, tag: u64) -> Output {
        assert!(std::ptr::eq(t.1, &t.4.users) && std::ptr::eq(t.3, &t.4.ctx));
        let keys = t.0.iter().fold(0, |sum, k| sum * 10 + u64::from(k[0]));
        Output([tag, keys, u64::from(u16::from_le_bytes([t.2 .0, t.2 .1]))])
    }
    pub(super) unsafe fn out_explicit(t: Task) -> Output {
        task(t, 1)
    }
    pub(super) unsafe fn out_active(t: Task) -> Output {
        task(t, 2)
    }
    pub(super) unsafe fn out_map(a: All) -> Holder {
        assert!(std::ptr::eq(a.0, a.1 .2.users.entries.as_slice()));
        assert_eq!(*a.1 .1, 88);
        let flags = a.1 .0;
        if flags.0 == 3 {
            Holder(Rows::Tree(
                a.0.iter().map(|r| ([r[0] as u8; 20], [r[0]; 3])).collect(),
            ))
        } else {
            Holder(Rows::Ring(a.0.iter().map(|r| [r[0]; 6]).collect()))
        }
    }
    pub(super) unsafe fn out_consume(f: Flatten) -> Output {
        assert!(f.1.is_none() && f.2.is_none());
        match f.0 .0 {
            Iter::Ring(it) => Output([3, it.len() as u64, it.map(|r| r[0]).sum()]),
            Iter::Tree(it) => Output([4, it.len() as u64, it.map(|(_, r)| r[0]).sum()]),
        }
    }
    #[test]
    fn layout() {
        use std::mem::{offset_of, size_of};
        assert_eq!(offset_of!(Owner, users), 0x60);
        assert_eq!(offset_of!(Owner, active), 0x110);
        assert_eq!(offset_of!(Owner, mode), 0x140);
        assert_eq!(offset_of!(Owner, ctx), 0x148);
        assert_eq!(size_of::<Task>(), 56);
        assert_eq!(size_of::<All>(), 24);
        assert_eq!(size_of::<Flatten>(), 136);
        assert_eq!(size_of::<Rows>(), 32);
    }
    #[test]
    fn explicit_precedes_both_overrides() {
        let keys = BTreeMap::from([([5; 20], ()), ([1; 20], ()), ([5; 20], ())]);
        assert_eq!(
            choose_accounts(&owner(true), 3, 255, Some(&keys), true).0,
            [1, 15, 0xff03]
        )
    }
    #[test]
    fn empty_explicit_stays_explicit() {
        assert_eq!(
            choose_accounts(&owner(false), 2, 0, Some(&BTreeMap::new()), false).0,
            [1, 0, 2]
        )
    }
    #[test]
    fn local_active_set() {
        assert_eq!(
            choose_accounts(&owner(false), 2, 13, None, false).0,
            [2, 38, 0x0d02]
        )
    }
    #[test]
    fn either_override() {
        assert_eq!(
            choose_accounts(&owner(false), 2, 0, None, true).0,
            [3, 2, 3]
        );
        assert_eq!(
            choose_accounts(&owner(true), 3, 0, None, false).0,
            [4, 2, 3]
        )
    }
    #[test]
    fn empty_scan() {
        let mut o = owner(true);
        o.users.entries.clear();
        assert_eq!(choose_accounts(&o, 3, 0, None, true).0, [4, 0, 0]);
        assert_eq!(choose_accounts(&o, 2, 0, None, true).0, [3, 0, 0])
    }
}

// Keep these interfaces public to retain the full iterator result and
// collection calling convention even though this selector uses only keys.
#[no_mangle]
pub fn take_key<'a>(i: &mut btree_map::Keys<'a, Key, ()>) -> Option<&'a Key> {
    i.next()
}
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[no_mangle]
pub fn collection() -> for<'a> fn(btree_map::Keys<'a, Key, ()>) -> Vec<&'a Key> {
    gather
}
#[no_mangle]
pub fn pairs<'a>() -> fn(&mut btree_map::Iter<'a, Key, ()>) -> Option<(&'a Key, &'a ())> {
    Iterator::next
}
