// SPDX-License-Identifier: MIT
#[cfg(not(any(test, model)))]
mod allocator;
use chrono::NaiveDateTime as Time;
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
type Key = [u8; 20];
#[repr(C)]
pub struct Input {
    score: Option<f64>,
    rest: [u64; 9],
    stamp: Time,
}
#[repr(C)]
pub struct Value(Option<f64>, Option<[u64; 3]>, f64);
type Row = (Key, Value);
pub enum Map<T> {
    Ring(VecDeque<(Key, T)>),
    Tree(BTreeMap<Key, T>),
}
impl<T> Map<T> {
    #[inline]
    fn get(&self, key: &Key) -> Option<&T> {
        match self {
            Self::Ring(v) => lookup(v, key).ok().and_then(|i| v.get(i).map(|(_, v)| v)),
            Self::Tree(t) => t.get(key),
        }
    }
}
#[repr(C)]
pub struct State {
    pad: [u64; 37],
    latest: Map<[u64; 3]>,
}
pub enum Iter<'a> {
    Ring(vec_deque::Iter<'a, (Key, Input)>),
    Tree(btree_map::Iter<'a, Key, Input>),
}
impl<'a> Iterator for Iter<'a> {
    type Item = (&'a Key, &'a Input);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(q) => q.next().map(|(k, v)| (k, v)),
            Self::Tree(m) => tree_next(m),
        }
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Ring(q) => q.size_hint(),
            Self::Tree(m) => m.size_hint(),
        }
    }
}
#[inline(never)]
pub fn project(it: Iter<'_>, now: &Time, state: &State) -> Vec<Row> {
    Own { it, now, state }.collect()
}
struct Own<'a> {
    it: Iter<'a>,
    now: &'a Time,
    state: &'a State,
}
impl Iterator for Own<'_> {
    type Item = Row;
    #[inline(always)]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.it.size_hint()
    }
    #[inline(always)]
    fn next(&mut self) -> Option<Row> {
        self.it.next().map(
            #[inline(always)]
            |(k, v)| {
                let now = self.now;
                let state = self.state;
                let key = *k;
                let d = now.signed_duration_since(v.stamp);
                let seconds = (d.num_seconds() as f64 + d.subsec_nanos() as f64 / 1e9).max(0.);
                let age = if seconds.is_finite() { seconds } else { 0. };
                let score = v.score;
                let extra = state.latest.get(&key).copied();
                (*k, Value(score, extra, age))
            },
        )
    }
}
const _: () = {
    assert!(size_of::<(Key, Input)>() == 128);
    assert!(size_of::<Row>() == 80);
    assert!(std::mem::offset_of!(Input, stamp) == 88);
};
#[cfg(not(any(test, model)))]
fn main() {
    std::hint::black_box(project as *const ());
}

#[inline(never)]
fn lookup<T>(v: &VecDeque<(Key, T)>, key: &Key) -> Result<usize, usize> {
    v.binary_search_by(|(k, _)| k.cmp(key))
}

#[inline(never)]
fn tree_next<'a>(m: &mut btree_map::Iter<'a, Key, Input>) -> Option<(&'a Key, &'a Input)> {
    m.next()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::NaiveDate;

    fn at(sec: u32, nanos: u32) -> Time {
        NaiveDate::from_ymd_opt(2024, 1, 1)
            .unwrap()
            .and_hms_nano_opt(0, 0, sec, nanos)
            .unwrap()
    }
    fn key(i: u16) -> Key {
        let mut a = [0; 20];
        a[18..].copy_from_slice(&i.to_be_bytes());
        a
    }
    fn input(i: u16) -> Input {
        Input {
            score: if i % 2 == 0 { Some(-0.0) } else { None },
            rest: [u64::MAX; 9],
            stamp: at(4, 750_000_000),
        }
    }
    fn state(latest: Map<[u64; 3]>) -> State {
        State {
            pad: [0; 37],
            latest,
        }
    }
    #[test]
    fn empty_inputs() {
        let s = state(Map::Tree(BTreeMap::new()));
        assert!(project(Iter::Tree(BTreeMap::new().iter()), &at(0, 0), &s).is_empty());
        assert!(project(Iter::Ring(VecDeque::new().iter()), &at(0, 0), &s).is_empty());
    }
    #[test]
    fn wrapped_ring_and_fractional_age() {
        let mut q = VecDeque::with_capacity(8);
        q.extend((0..8).map(|i| (key(i), input(i))));
        for _ in 0..5 {
            q.pop_front();
        }
        q.extend((8..12).map(|i| (key(i), input(i))));
        assert!(!q.as_slices().1.is_empty());
        let triples = [(key(7), [u64::MAX, 0, 3]), (key(11), [4, 5, 6])];
        for map in [Map::Tree(triples.into()), Map::Ring(triples.into())] {
            let result = project(Iter::Ring(q.iter()), &at(6, 125_000_000), &state(map));
            assert_eq!(result.len(), 7);
            for (i, (k, v)) in (5..12).zip(result) {
                assert_eq!(k, key(i));
                assert_eq!(v.0.map(f64::to_bits), input(i).score.map(f64::to_bits));
                assert_eq!(v.1, triples.iter().find(|row| row.0 == k).map(|row| row.1));
                assert_eq!(v.2, 1.375);
            }
        }
    }
    #[test]
    fn tree_to_wrapped_lookup() {
        let rows: BTreeMap<_, _> = (0..300).rev().map(|i| (key(i), input(i))).collect();
        let mut q = VecDeque::with_capacity(16);
        q.extend((0..16).map(|i| (key(i), [i as u64; 3])));
        for _ in 0..10 {
            q.pop_front();
        }
        q.extend((16..24).map(|i| (key(i), [i as u64; 3])));
        assert!(!q.as_slices().1.is_empty());
        let result = project(
            Iter::Tree(rows.iter()),
            &at(4, 749_999_999),
            &state(Map::Ring(q)),
        );
        assert_eq!(result.len(), 300);
        for (i, (k, v)) in (0..300).zip(result) {
            assert_eq!(k, key(i));
            assert_eq!(v.1, (10..24).contains(&i).then_some([i as u64; 3]));
            assert_eq!(v.2.to_bits(), 0);
        }
    }
    #[test]
    fn equal_and_one_nanosecond() {
        let rows = BTreeMap::from([(key(1), input(1))]);
        let s = state(Map::Ring(VecDeque::new()));
        for (ns, expected) in [(750_000_000, 0.), (750_000_001, 1e-9)] {
            let result = project(Iter::Tree(rows.iter()), &at(4, ns), &s);
            assert_eq!(result[0].1 .2, expected);
        }
    }
}

#[cfg(model)]
fn main() {
    use chrono::{NaiveDate, TimeDelta};
    fn key(i: u64) -> Key {
        let mut bytes = [0; 20];
        bytes[12..].copy_from_slice(&i.to_be_bytes());
        bytes
    }
    let now = NaiveDate::from_ymd_opt(2024, 1, 2)
        .unwrap()
        .and_hms_opt(0, 0, 0)
        .unwrap();
    let ages = [
        0,
        1,
        -1,
        1_000_000_000,
        1_375_000_000,
        -2_125_000_000,
        999_999_999,
        86_400_000_000_000,
    ];
    for tree in [false, true] {
        for large in [false, true] {
            for n in 0..=ages.len() {
                let rows = ages[..n].iter().enumerate().map(|(j, age)| {
                    let i = j as u64;
                    let stamp = now - TimeDelta::nanoseconds(*age);
                    let score = (i % 2 != 0).then_some(f64::from_bits(0x8000_0000_0000_0000 + i));
                    (
                        key(i),
                        Input {
                            score,
                            rest: [0; 9],
                            stamp,
                        },
                    )
                });
                let triples = [0u64, 3, 5, 7].map(|i| (key(i), [i, i + 10, u64::MAX - i]));
                let latest = if large {
                    Map::Tree(triples.into())
                } else {
                    let mut q = VecDeque::with_capacity(8);
                    q.extend([(key(0), [0; 3]); 6]);
                    q.extend(triples[..2].iter().copied());
                    q.drain(..6);
                    q.extend(triples[2..].iter().copied());
                    assert!(!q.as_slices().1.is_empty());
                    Map::Ring(q)
                };
                let state = State {
                    pad: [0; 37],
                    latest,
                };
                let result = if tree {
                    let map: BTreeMap<_, _> = rows.collect();
                    project(Iter::Tree(map.iter()), &now, &state)
                } else {
                    let mut q = VecDeque::with_capacity(8);
                    for _ in 0..6 {
                        q.push_back((
                            key(0),
                            Input {
                                score: None,
                                rest: [0; 9],
                                stamp: now,
                            },
                        ));
                    }
                    let mut it = rows;
                    q.extend(it.by_ref().take(2));
                    q.drain(..6);
                    q.extend(it);
                    if n > 2 {
                        assert_eq!(q.as_slices().0.len(), 2);
                    }
                    project(Iter::Ring(q.iter()), &now, &state)
                };
                print!("{} {} {}", tree as u8, large as u8, n);
                for (k, v) in result {
                    print!(" ");
                    for b in k {
                        print!("{b:02x}");
                    }
                    print!("/{:x}", v.0.is_some() as u8);
                    if let Some(x) = v.0 {
                        print!(":{:016x}", x.to_bits());
                    }
                    print!("/{:x}", v.1.is_some() as u8);
                    if let Some(words) = v.1 {
                        for w in words {
                            print!(":{w:016x}");
                        }
                    }
                    print!("/{:016x}", v.2.to_bits());
                }
                println!();
            }
        }
    }
}
