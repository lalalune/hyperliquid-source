//! RE-007 risk, node #115, a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
//! Inferred field names and layouts. Opaque words carry no assumed financial units.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use indexmap::IndexMap;
use rayon::prelude::*;
use std::{
    collections::{btree_set, vec_deque, BTreeMap, BTreeSet, VecDeque},
    hint::black_box,
};
#[cfg(not(test))]
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Key = [u8; 20];
enum Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
#[repr(C)]
struct State {
    a: Map<u64, [u64; 3]>,
    b: Map<u32, [u64; 2]>,
    tail: [u64; 2],
}
#[repr(C)]
struct Spot {
    prefix: [u64; 110],
    users: IndexMap<Key, State>,
}
enum Keys {
    Ring(VecDeque<Key>),
    Tree(BTreeSet<Key>),
}
enum Iter {
    Ring(vec_deque::IntoIter<Key>),
    Tree(btree_set::IntoIter<Key>),
}
impl IntoIterator for Keys {
    type Item = Key;
    type IntoIter = Iter;
    fn into_iter(self) -> Iter {
        match self {
            Keys::Ring(q) => Iter::Ring(q.into_iter()),
            Keys::Tree(t) => Iter::Tree(t.into_iter()),
        }
    }
}
impl Iterator for Iter {
    type Item = Key;
    fn next(&mut self) -> Option<Key> {
        match self {
            Iter::Ring(q) => q.next(),
            Iter::Tree(t) => t.next(),
        }
    }
}
#[repr(C)]
struct Row {
    prefix: [u64; 12],
    users: IndexMap<Key, [u64; 15]>,
    rest: [u64; (0x510 - 0xa8) / 8],
}
type Context = Vec<Row>;

impl<K, V> Map<K, V> {
    fn empty(&self) -> bool {
        match self {
            Map::Ring(q) => q.is_empty(),
            Map::Tree(t) => t.is_empty(),
        }
    }
}
impl State {
    #[inline(never)]
    fn retain_nonzero(&mut self) {
        match &mut self.a {
            Map::Ring(q) => q.retain(|(_, v)| v[0] | v[1] != 0),
            Map::Tree(t) => {
                t.retain(|_, v| v[0] | v[1] != 0);
                if t.len() < 32 {
                    self.a = Map::Ring(std::mem::take(t).into_iter().collect());
                }
            }
        }
    }
    #[inline(always)]
    fn clean(&mut self) -> bool {
        self.retain_nonzero();
        self.a.empty() && self.b.empty() && self.tail == [0; 2]
    }
}

// Parallel collector model. Keys in the input are unique.
#[inline(never)]
fn select((users, ctx): (&mut indexmap::map::Slice<Key, State>, &&Context)) -> Keys {
    let mut selected: Vec<Key> = users
        .par_iter_mut()
        .filter_map(|(k, s)| {
            (s.clean() && ctx.iter().any(|row| row.users.contains_key(k))).then_some(*k)
        })
        .collect();
    selected.sort_unstable();
    if selected.len() > 64 {
        Keys::Tree(selected.into_iter().collect())
    } else {
        Keys::Ring(selected.into())
    }
}
#[inline(never)]
fn remove(users: &mut IndexMap<Key, State>, key: &Key) -> Option<State> {
    users.swap_remove(key)
}
#[inline(never)]
fn prune(s: &mut Spot, arg: &Context) {
    let n = s.users.len();
    let keys = select((s.users.as_mut_slice(), &arg));
    let len = match &keys {
        Keys::Ring(q) => q.len(),
        Keys::Tree(t) => t.len(),
    };
    ext::report(len, n);
    for k in keys {
        remove(&mut s.users, &k);
    }
}
#[cfg(not(test))]
fn main() {
    black_box(consume::<u32, [u64; 2]> as fn(_));
    black_box(consume::<u64, [u64; 3]> as fn(_));
    black_box(prune as fn(&mut Spot, &Context));
}
#[inline(never)]
fn consume<K, V>(map: BTreeMap<K, V>) {
    for e in map {
        black_box(e);
    }
}

#[cfg(test)]
mod ext {
    use std::cell::Cell;
    thread_local! {pub static COUNTS:Cell<(usize,usize)>=const{Cell::new((0,0))};}
    pub fn report(a: usize, b: usize) {
        COUNTS.set((a, b));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn empty() -> State {
        State {
            a: Map::Ring(VecDeque::new()),
            b: Map::Tree(BTreeMap::new()),
            tail: [0; 2],
        }
    }
    fn key(i: u8) -> Key {
        let mut k = [0; 20];
        k[19] = i;
        k
    }
    fn setup(n: u8) -> (Spot, Context) {
        let s = Spot {
            prefix: [0; 110],
            users: (0..n).rev().map(|i| (key(i), empty())).collect(),
        };
        let row = Row {
            prefix: [0; 12],
            users: (0..n).map(|i| (key(i), [0; 15])).collect(),
            rest: [0; 141],
        };
        (s, vec![row])
    }
    #[test]
    fn cutover() {
        assert_eq!(std::mem::size_of::<Row>(), 0x510);
        assert_eq!(std::mem::size_of::<State>(), 80);
        assert_eq!(std::mem::offset_of!(Spot, users), 0x370);
        for n in [0, 1, 64, 65] {
            let (mut s, c) = setup(n);
            let keys = select((s.users.as_mut_slice(), &&c));
            assert_eq!(matches!(keys, Keys::Tree(_)), n > 64);
            assert!(keys.into_iter().eq((0..n).map(key)));
            prune(&mut s, &c);
            assert!(s.users.is_empty());
            assert_eq!(ext::COUNTS.get(), (n as usize, n as usize));
        }
    }
    #[test]
    fn vetoes_and_swaps() {
        let (mut s, mut c) = setup(7);
        c[0].users.swap_remove(&key(6));
        s.users[&key(6)].a = Map::Ring(VecDeque::from([(4, [0, 0, 9])]));
        s.users[&key(5)].a = Map::Tree(BTreeMap::from([(1, [0, 1, 0])]));
        s.users[&key(4)].a = Map::Ring(VecDeque::from([(1, [1, 0, 0])]));
        s.users[&key(3)].b = Map::Ring(VecDeque::from([(2, [0, 0])]));
        s.users[&key(2)].tail[1] = 1;
        s.users[&key(0)].tail[0] = 1;
        prune(&mut s, &c);
        assert_eq!(ext::COUNTS.get(), (1, 7));
        assert!(s.users[&key(6)].a.empty());
        assert!(s.users.keys().copied().eq([6, 5, 4, 3, 2, 0].map(key)));
        assert!(remove(&mut s.users, &key(1)).is_none());
    }
    #[test]
    fn clean_before_membership() {
        for n in [31, 32] {
            let (mut s, mut c) = setup(1);
            s.users[&key(0)].a = Map::Tree((0..=n).map(|i| (i, [i, 0, 99])).collect());
            prune(&mut s, &vec![]);
            assert_eq!(matches!(s.users[&key(0)].a, Map::Tree(_)), n == 32);
            s.users[&key(0)].a = Map::Tree(BTreeMap::from([(4, [0, 0, 1])]));
            c.insert(
                0,
                Row {
                    prefix: [0; 12],
                    users: IndexMap::new(),
                    rest: [0; 141],
                },
            );
            prune(&mut s, &c);
            assert!(s.users.is_empty());
        }
    }
}
