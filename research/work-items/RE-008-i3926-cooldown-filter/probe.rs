use std::collections::{btree_map, vec_deque, BTreeMap, BTreeSet, VecDeque};
#[cfg(not(test))]
mod allocator;
pub enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub struct IntoIter<K, V>(Forms<K, V>);
enum Forms<K, V> {
    Small(vec_deque::IntoIter<(K, V)>),
    Large(btree_map::IntoIter<K, V>),
}
impl<K, V> Iterator for IntoIter<K, V> {
    type Item = (K, V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            Forms::Small(rows) => rows.next(),
            Forms::Large(rows) => rows.next(),
        }
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.0 {
            Forms::Small(rows) => rows.size_hint(),
            Forms::Large(rows) => rows.size_hint(),
        }
    }
}
impl<K, V> IntoIterator for Map<K, V> {
    type Item = (K, V);
    type IntoIter = IntoIter<K, V>;
    fn into_iter(self) -> Self::IntoIter {
        IntoIter(match self {
            Self::Small(rows) => Forms::Small(rows.into_iter()),
            Self::Large(rows) => Forms::Large(rows.into_iter()),
        })
    }
}
#[derive(Copy, Clone, PartialOrd, Ord, PartialEq, Eq)]
pub struct Address([u8; 20]);
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Value {
    First(u64),
    Second(u64),
    Third(u64),
}
type Row = (Address, Value);
pub struct State {
    pub active: bool,
    pub jailed: BTreeSet<Address>,
    pub previous: BTreeMap<Address, u64>,
}
type Inputs<'a> = (&'a State, &'a u64);
#[no_mangle]
#[inline(never)]
pub fn eligible(input: &&Inputs<'_>, key: &Address) -> bool {
    let (state, now) = **input;
    if !state.active {
        return true;
    }
    if state.jailed.contains(key) {
        return false;
    }
    state
        .previous
        .get(key)
        .is_none_or(|t| t.saturating_add(900) <= *now)
}

pub struct Eligible<'a> {
    rows: IntoIter<Address, Value>,
    inputs: Inputs<'a>,
}
impl Iterator for Eligible<'_> {
    type Item = Row;
    #[inline]
    fn next(&mut self) -> Option<Row> {
        let pred = &self.inputs;
        self.rows.find(|(k, _)| eligible(&pred, k))
    }
}
#[inline(never)]
pub fn adjust(rows: Map<Address, Value>, state: &State, time: &u64) -> Vec<Row> {
    Eligible {
        rows: rows.into_iter(),
        inputs: (state, time),
    }
    .collect()
}
#[cfg(not(test))]
fn main() {
    std::hint::black_box((
        drain as *const (),
        drop_iter as *const (),
        reserve_words as *const (),
        reserve_triples as *const (),
    ));
    std::hint::black_box(adjust as *const ());
}

#[no_mangle]
pub fn reserve_words(v: &mut Vec<u64>, n: usize) {
    v.reserve(n)
}
#[no_mangle]
pub fn reserve_triples(v: &mut Vec<[u8; 3]>, n: usize) {
    v.reserve(n)
}
#[no_mangle]
pub fn drain(m: Map<Address, Value>) {
    let mut i = m.into_iter();
    while let Some(x) = i.next() {
        std::hint::black_box(x);
    }
}
#[no_mangle]
pub fn drop_iter(m: IntoIter<Address, Value>) {
    drop(m)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn key(i: u16) -> Address {
        let mut a = [0; 20];
        a[18..].copy_from_slice(&i.to_be_bytes());
        Address(a)
    }
    fn row(i: u16) -> Row {
        let n = i as u64;
        (
            key(i),
            match i % 3 {
                0 => Value::First(n),
                1 => Value::Second(n),
                _ => Value::Third(n),
            },
        )
    }
    fn state() -> State {
        State {
            active: true,
            jailed: BTreeSet::from([key(0)]),
            previous: BTreeMap::from([(key(1), 101), (key(2), 100), (key(3), 99)]),
        }
    }
    fn check(rows: Map<Address, Value>, s: &State, expected: &[u16]) {
        let got = adjust(rows, s, &1000);
        assert_eq!(got.len(), expected.len());
        for ((k, v), i) in got.into_iter().zip(expected) {
            let (a, b) = row(*i);
            assert_eq!(k.0, a.0);
            assert_eq!(v, b);
        }
    }
    #[test]
    fn empty_and_rejected() {
        check(Map::Small(VecDeque::new()), &state(), &[]);
        check(Map::Large(BTreeMap::new()), &state(), &[]);
        check(Map::Small([row(0), row(1)].into()), &state(), &[]);
    }
    #[test]
    fn boundary_and_inactive() {
        let input = [0, 1, 2, 3, 4].map(row);
        let mut s = state();
        check(Map::Small(input.into()), &s, &[2, 3, 4]);
        check(Map::Large(input.into_iter().collect()), &s, &[2, 3, 4]);
        s.active = false;
        check(Map::Small(input.into()), &s, &[0, 1, 2, 3, 4]);
    }
    #[test]
    fn wrapped_and_growing() {
        let mut q = VecDeque::with_capacity(16);
        q.extend((0..16).map(row));
        for _ in 0..12 {
            q.pop_front();
        }
        q.extend((16..24).map(row));
        assert!(!q.as_slices().1.is_empty());
        let mut s = state();
        s.jailed.insert(key(17));
        check(
            Map::Small(q),
            &s,
            &[12, 13, 14, 15, 16, 18, 19, 20, 21, 22, 23],
        );
    }
    #[test]
    fn tree_preserves_all_variants() {
        let mut s = state();
        s.jailed.extend((4..512).step_by(2).map(key));
        let mut expected = vec![2];
        expected.extend((3..512).step_by(2));
        check(Map::Large((0..512).rev().map(row).collect()), &s, &expected);
    }
}
