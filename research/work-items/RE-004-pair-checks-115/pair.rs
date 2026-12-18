// SPDX-License-Identifier: MIT
//! RE-004 #3908. Node #115 validation for the two owner layouts.
#![allow(dead_code)]
use std::collections::{btree_map, vec_deque, BTreeMap, BTreeSet, VecDeque};
#[cfg(short)]
const OFFSET: usize = 0x3968;
#[cfg(not(short))]
const OFFSET: usize = 0x44d8;
#[cfg(test)]
use tests::*;
type Key = [u8; 20];
// Opaque 160-byte storage. The collector interprets the rows.
type Record = [u64; 20];
enum Rows<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
enum Iter<'a, K, V> {
    Ring(vec_deque::Iter<'a, (K, V)>),
    Tree(btree_map::Iter<'a, K, V>),
}
struct View<'a, K, V>(Iter<'a, K, V>);
fn rows<K, V>(r: &Rows<K, V>) -> View<'_, K, V> {
    View(match r {
        Rows::Ring(r) => Iter::Ring(r.iter()),
        Rows::Tree(t) => Iter::Tree(t.iter()),
    })
}
type Value = (usize, u8);
#[repr(C)]
pub struct Owner {
    a: [u8; 0x398],
    pairs: Rows<usize, Record>,
    b: [u8; OFFSET - 0x3b8],
    map: Rows<Key, Value>,
}
#[repr(u16)]
pub enum ErrCode {
    Data([u128; 6]) = 0,
    Invalid = 0x166,
    Last = 0x1a1,
}
type Resp = Result<(), ErrCode>;
#[repr(C)]
struct Check<'a>(View<'a, usize, Record>, Key);
#[cfg(not(test))]
extern "Rust" {
    #[cfg_attr(short, link_name = "check_short")]
    #[cfg_attr(not(short), link_name = "check_long")]
    fn nextstep(o: &Owner, k: Key, mode: u8) -> Resp;
    fn items(q: Check) -> BTreeSet<usize>;
}
#[inline(never)]
fn follow(o: &Owner, k: Key, mode: u8) -> Resp {
    unsafe { nextstep(o, k, mode) }
}
#[inline(never)]
fn collect(q: Check) -> BTreeSet<usize> {
    unsafe { items(q) }
}
#[inline(never)]
fn remove(s: &mut BTreeSet<usize>, k: &usize) -> bool {
    unsafe { erase(s, k) }
}
#[cfg(not(test))]
extern "Rust" {
    fn erase(s: &mut BTreeSet<usize>, k: &usize) -> bool;
}
#[inline(never)]
fn search(q: &VecDeque<(Key, Value)>, k: &Key) -> Result<usize, usize> {
    q.binary_search_by(|(key, _)| key.cmp(k))
}
fn get<'a>(r: &'a Rows<Key, Value>, k: &Key) -> Option<&'a Value> {
    match r {
        Rows::Ring(q) => q.get(search(q, k).ok()?).map(|(_, v)| v),
        Rows::Tree(t) => t.get(k),
    }
}
#[inline(never)]
fn validate(o: &Owner, k: Key, b: u8) -> Resp {
    let z = 0usize;

    if lookup(o, &k) != Some(&(z, b)) {
        return Err(ErrCode::Invalid);
    }
    let mut s = pairs(&o.pairs, k);
    remove(&mut s, &z);
    if !s.is_empty() {
        return Err(ErrCode::Invalid);
    }
    follow(o, k, 4)?;
    Ok(())
}

#[no_mangle]
pub fn rm() -> fn(&mut BTreeSet<usize>, &usize) -> bool {
    remove
}
#[no_mangle]
pub fn call() -> fn(&Owner, Key, u8) -> Resp {
    follow
}
#[no_mangle]
pub fn remove_next(i: &mut std::collections::btree_set::IntoIter<usize>) -> Option<usize> {
    i.next()
}

#[no_mangle]
pub fn dispatch(o: &Owner, k: Key, b: u8) -> Resp {
    validate(o, k, b)
}

fn lookup<'a>(o: &'a Owner, k: &Key) -> Option<&'a Value> {
    get(&o.map, k)
}

fn pairs(r: &Rows<usize, Record>, k: Key) -> BTreeSet<usize> {
    collect(Check(rows(r), k))
}

#[cfg(test)]
mod tests {
    use super::*;
    const K: Key = [8; 20];
    const OTHER: Key = [9; 20];
    fn call_with(tree: bool, v: Value, k: Key, flag: u8, ids: &[usize]) -> Resp {
        let regs = [(K, v)];
        let rows = ids.iter().map(|&n| (n, [0; 20]));
        let o = Owner {
            a: [0; 0x398],
            pairs: if tree {
                Rows::Tree(rows.collect())
            } else {
                Rows::Ring(rows.collect())
            },
            b: [0; OFFSET - 0x3b8],
            map: if tree {
                Rows::Tree(regs.into_iter().collect())
            } else {
                Rows::Ring(regs.into_iter().collect())
            },
        };
        dispatch(&o, k, flag)
    }
    // Controlled boundary effects. Fixtures make every supplied ID relevant.
    pub(super) unsafe fn items(q: Check) -> BTreeSet<usize> {
        assert_eq!(q.1, K);
        match q.0 .0 {
            Iter::Tree(t) => t.map(|(&n, _)| n).collect(),
            Iter::Ring(r) => r.map(|&(n, _)| n).collect(),
        }
    }
    pub(super) unsafe fn erase(s: &mut BTreeSet<usize>, k: &usize) -> bool {
        assert_eq!(*k, 0);
        s.remove(k)
    }
    pub(super) unsafe fn nextstep(o: &Owner, k: Key, mode: u8) -> Resp {
        assert_eq!((k, mode), (K, 4));
        if lookup(o, &k).unwrap().1 == 1 {
            Err(ErrCode::Data([11; 6]))
        } else {
            Ok(())
        }
    }
    #[test]
    fn layout() {
        use std::mem::{offset_of, size_of};
        assert_eq!(offset_of!(Owner, pairs), 0x398);
        assert_eq!(offset_of!(Owner, map), OFFSET);
        assert_eq!(size_of::<(Key, Value)>(), 40);
        assert_eq!(size_of::<(usize, Record)>(), 168);
        assert_eq!(size_of::<Check>(), 96);
        assert_eq!(size_of::<Resp>(), 112);
    }
    #[test]
    fn lookup_rejections() {
        for tree in [false, true] {
            for (v, k, b) in [((0, 1), OTHER, 1), ((1, 1), K, 1), ((0, 1), K, 0)] {
                assert!(matches!(
                    call_with(tree, v, k, b, &[]),
                    Err(ErrCode::Invalid)
                ));
            }
        }
    }
    #[test]
    fn only_zero_or_empty() {
        for tree in [false, true] {
            for ids in [&[][..], &[0]] {
                assert!(call_with(tree, (0, 0), K, 0, ids).is_ok())
            }
            for ids in [&[1][..], &[0, 1]] {
                assert!(matches!(
                    call_with(tree, (0, 0), K, 0, ids),
                    Err(ErrCode::Invalid)
                ))
            }
        }
    }
    #[test]
    fn propagate() {
        for tree in [false, true] {
            assert!(matches!(call_with(tree,(0,1),K,1,&[0]),Err(ErrCode::Data(x)) if x==[11;6]));
        }
    }
}
