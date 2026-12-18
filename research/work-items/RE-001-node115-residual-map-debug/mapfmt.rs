#![allow(dead_code)]
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::fmt::{self, Debug};
enum M<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
enum Iter<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Iter::Small(r) => r.next().map(|(k, v)| (k, v)),
            Iter::Large(t) => t.next(),
        }
    }
}
impl<K: Debug, V: Debug> Debug for M<K, V> {
    #[inline(always)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut map = f.debug_map();
        let it = match self {
            M::Small(r) => Iter::Small(r.iter()),
            M::Large(t) => Iter::Large(t.iter()),
        };
        for (k, v) in it {
            map.entry(&k, &v);
        }
        map.finish()
    }
}
macro_rules! layout {
    ($($name:ident: $field:ty),*) => { $(
        #[derive(Debug)]
        struct $name($field);
    )* };
}
layout!(Account: [u8;20], StateA: [u64;11], StateB: [u64;11],
        Validator:[u8;20], Round:u64, Ip:u32, Status:[u64;6],
        Id:u64, OrderA:u64, OrderB:u64, Client:u64, OrderId:u64,
        Priority:[u64;2], OrderKey:u64, User:u64, Tracker:u64);
layout!(LevelKey: u64, LevelA: [u64;16], LevelB: [u64;16],
        Oid: u64, OrderRowA: [u64;27], OrderRowB: [u64;27]);
type Rounds = M<Validator, Round>;
macro_rules! retain {
    ($key:ty,$value:ty,$map:ty) => {
        (
            <$map as Debug>::fmt as fn(&_, &mut _) -> _,
            btree_map::Iter::<$key, $value>::next as fn(&mut _) -> _,
        )
    };
}
fn main() {
    std::hint::black_box((
        retain!(Account, StateA, &M<Account, StateA>),
        retain!(Account, StateB, &M<Account, StateB>),
        retain!(Validator, Round, &M<Validator, Round>),
        retain!(Validator, Rounds, M<Validator, Rounds>),
        retain!(Ip, Status, &M<Ip, Status>),
        retain!(Id, OrderA, M<Id, OrderA>),
        retain!(Id, OrderB, M<Id, OrderB>),
        retain!(Client, OrderId, M<Client, OrderId>),
        retain!(OrderId, Client, M<OrderId, Client>),
        retain!(Priority, Id, M<Priority, Id>),
        retain!(OrderId, OrderKey, M<OrderId, OrderKey>),
        retain!(User, Tracker, M<User, Tracker>),
        retain!(LevelKey, LevelA, &M<LevelKey, LevelA>),
        retain!(LevelKey, LevelB, &M<LevelKey, LevelB>),
        retain!(Oid, OrderRowA, &M<Oid, OrderRowA>),
        retain!(Oid, OrderRowB, &M<Oid, OrderRowB>),
    ));
}
