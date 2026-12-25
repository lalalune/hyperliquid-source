#![forbid(unsafe_code)]
#![allow(non_snake_case)]
use serde::ser::SerializeStruct;


use serde::{Serialize, Serializer};

pub mod slab {
    use serde::{Serialize, Serializer};

    #[repr(C)]
    pub struct Entry272(pub [u64; 34]);
    impl Serialize for Entry272 {
        #[inline(never)]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            let v = std::hint::black_box(self);
            s.serialize_u64(v.0[0])
        }
    }

    #[derive(Serialize)]
    pub struct SlabWire {
        pub e: Vec<Entry272>,
        pub l: usize,
        pub n: usize,
    }
}

pub mod db {
    use serde::{Serialize, Serializer};

    #[repr(C)]
    pub struct DbOrderCore(pub [u64; 21]);
    impl Serialize for DbOrderCore {
        #[inline(never)]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            let v = std::hint::black_box(self);
            s.serialize_u64(v.0[0])
        }
    }

    #[derive(Serialize)]
    #[repr(C)]
    pub struct DbOrderWithPriority {
        pub dbOrder: DbOrderCore,
        pub priorityRate: Option<u32>,
    }
}


pub mod twap {
    use serde::{Serialize, Serializer};
    use std::collections::{BTreeMap, VecDeque};

    pub enum HybridMap<K, V> {
        BTree(BTreeMap<K, V>),
        Deque(VecDeque<(K, V)>),
    }
    enum HybridMapIterInner<'a, K, V> {
        BTree(std::collections::btree_map::Iter<'a, K, V>),
        Deque(std::collections::vec_deque::Iter<'a, (K, V)>),
    }
    pub struct HybridMapIter<'a, K, V>(HybridMapIterInner<'a, K, V>);
    impl<'a, K, V> Iterator for HybridMapIter<'a, K, V> {
        type Item = (&'a K, &'a V);
        fn next(&mut self) -> Option<Self::Item> {
            match &mut self.0 {
                HybridMapIterInner::BTree(it) => it.next(),
                HybridMapIterInner::Deque(it) => it.next().map(|(k, v)| (k, v)),
            }
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            match &self.0 {
                HybridMapIterInner::BTree(it) => it.size_hint(),
                HybridMapIterInner::Deque(it) => it.size_hint(),
            }
        }
    }
    impl<'a, K, V> ExactSizeIterator for HybridMapIter<'a, K, V> {
        fn len(&self) -> usize {
            match &self.0 {
                HybridMapIterInner::BTree(it) => it.len(),
                HybridMapIterInner::Deque(it) => it.len(),
            }
        }
    }
    impl<K, V> HybridMap<K, V> {
        #[inline]
        pub fn iter(&self) -> HybridMapIter<'_, K, V> {
            let inner = match self {
                HybridMap::BTree(m) => HybridMapIterInner::BTree(m.iter()),
                HybridMap::Deque(d) => HybridMapIterInner::Deque(d.iter()),
            };
            HybridMapIter(inner)
        }
    }
    impl<K: Serialize, V: Serialize> Serialize for HybridMap<K, V> {
        #[inline]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.collect_map(self.iter())
        }
    }

    #[repr(C)]
    pub struct HeapElem(pub [u64; 3]);
    impl Serialize for HeapElem {
        #[inline(never)]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_u64(std::hint::black_box(self).0[0])
        }
    }

    #[repr(C)]
    pub struct UserK(pub [u64; 3]); // 24 B
    impl Serialize for UserK {
        #[inline(never)]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_u64(std::hint::black_box(self).0[0])
        }
    }
    #[repr(C)]
    pub struct StateV(pub [u64; 4]); // 32 B -> (UserK, StateV) = 56 = 0x38 B!
    impl Serialize for StateV {
        #[inline(never)]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_u64(std::hint::black_box(self).0[0])
        }
    }
    #[repr(C)]
    pub struct WaitV(pub [u64; 4]); // 32 B -> (UserK, WaitV) = 56 = 0x38 B!
    impl Serialize for WaitV {
        #[inline(never)]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_u64(std::hint::black_box(self).0[0])
        }
    }


    #[derive(Serialize)]
    #[repr(C)]
    pub struct TwapTrackerExt {
        pub running_heap: Vec<HeapElem>,
        pub user_to_id_to_state: orderbook_rmp_wave3::ExtHybridMap<UserK, StateV>,
        pub user_to_id_to_waiting: orderbook_rmp_wave3::ExtHybridMap<UserK, WaitV>,
    }

    #[derive(Serialize)]
    #[repr(C)]
    pub struct TwapTrackerWire {
        pub running_heap: Vec<HeapElem>,
        pub user_to_id_to_state: HybridMap<UserK, StateV>,
        pub user_to_id_to_waiting: HybridMap<UserK, WaitV>,
    }
}

pub mod others {
    use serde::Serialize;
    #[derive(Clone, Debug, Serialize)] pub struct A { pub x: f64, pub y: f64, pub z: f64 }
    #[derive(Clone, Debug, Serialize)] pub struct B { pub name: String, pub v: f64, pub w: u64 }
    #[derive(Clone, Debug, Serialize)] pub struct C { pub p: f64, pub q: Vec<f64>, pub r: bool }
    #[derive(Clone, Debug, Serialize)] pub struct D { pub a: A, pub b: B, pub c: C, pub s: f64 }
    #[derive(Clone, Debug, Serialize)] pub struct E { pub l: Vec<A>, pub m: f64, pub n: String }
    #[derive(Clone, Debug, Serialize)] pub struct F { pub alpha: u64, pub beta: u64, pub gamma: u64, pub delta: u64, pub epsilon: u64, pub zeta: u64 }
    #[derive(Clone, Debug, Serialize)] pub struct G { pub field_one: u64, pub field_two: u64, pub field_three: u64, pub field_four: u64, pub field_five: u64, pub field_six: u64 }
    #[derive(Clone, Debug, Serialize, Default)] pub struct B1 { pub a1: u64, pub b1: String, pub c1: u32 }
    #[derive(Clone, Debug, Serialize, Default)] pub struct B2 { pub a2: u64, pub b2: String, pub c2: u32 }
    #[derive(Clone, Debug, Serialize, Default)] pub struct B3 { pub a3: u64, pub b3: String, pub c3: u32 }
    #[derive(Clone, Debug, Serialize, Default)] pub struct B4 { pub a4: u64, pub b4: String, pub c4: u32 }
    #[derive(Clone, Debug, Serialize, Default)] pub struct B5 { pub a5: u64, pub b5: String, pub c5: u32 }
    #[derive(Clone, Debug, Serialize, Default)] pub struct B6 { pub a6: u64, pub b6: String, pub c6: u32 }
}

#[inline(never)]
pub fn ser_rmp_named<T: Serialize>(v: &T) -> Vec<u8> { rmp_serde::to_vec_named(v).unwrap() }
#[inline(never)]
pub fn ser_rmp_compact<T: Serialize>(v: &T) -> Vec<u8> { rmp_serde::to_vec(v).unwrap() }
#[inline(never)]
pub fn ser_rmp_owned<T: Serialize>(v: &T) -> Vec<u8> {
    let mut s = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    v.serialize(&mut s).unwrap();
    s.into_inner()
}

#[inline(never)]
pub fn ser_json_pretty<T: Serialize>(v: &T) -> Vec<u8> { serde_json::to_vec_pretty(v).unwrap() }

fn main() {
    use others::*;
    use slab::*;
    use db::*;
    use twap::*;
    let a = A { x: 1.0, y: 2.0, z: 3.0 };
    let b = B { name: String::from("b"), v: 1.0, w: 2 };
    let c = C { p: 1.0, q: vec![1.0], r: true };
    let d = std::hint::black_box(D { a: a.clone(), b: b.clone(), c: c.clone(), s: 4.0 });
    let e = std::hint::black_box(E { l: vec![a], m: 1.0, n: String::new() });
    let f = std::hint::black_box(F { alpha: 1, beta: 2, gamma: 3, delta: 4, epsilon: 5, zeta: 6 });
    let g = std::hint::black_box(G { field_one: 1, field_two: 2, field_three: 3, field_four: 4, field_five: 5, field_six: 6 });
    let s = std::hint::black_box(SlabWire { e: vec![Entry272([0; 34])], l: 1, n: 2 });
    let db = std::hint::black_box(DbOrderWithPriority { dbOrder: DbOrderCore([0; 21]), priorityRate: Some(7) });
    let twe = std::hint::black_box(TwapTrackerExt { running_heap: vec![HeapElem([0; 3])], user_to_id_to_state: orderbook_rmp_wave3::ExtHybridMap::Deque(std::collections::VecDeque::new()), user_to_id_to_waiting: orderbook_rmp_wave3::ExtHybridMap::Deque(std::collections::VecDeque::new()) });
    let tw = std::hint::black_box(TwapTrackerWire { running_heap: vec![HeapElem([0; 3])], user_to_id_to_state: HybridMap::Deque(std::collections::VecDeque::new()), user_to_id_to_waiting: HybridMap::Deque(std::collections::VecDeque::new()) });
    let mut bm = std::collections::BTreeMap::new(); bm.insert(1u64, 2u64);
    let mut n = ser_rmp_named(&d).len() + ser_rmp_compact(&d).len()
        + ser_rmp_named(&e).len() + ser_rmp_compact(&e).len()
        + ser_rmp_named(&f).len() + ser_rmp_compact(&f).len()
        + ser_rmp_named(&g).len() + ser_rmp_compact(&g).len()
        + ser_rmp_named(&B1::default()).len() + ser_rmp_compact(&B1::default()).len()
        + ser_rmp_named(&B2::default()).len() + ser_rmp_compact(&B2::default()).len()
        + ser_rmp_named(&B3::default()).len() + ser_rmp_compact(&B3::default()).len()
        + ser_rmp_named(&B4::default()).len() + ser_rmp_compact(&B4::default()).len()
        + ser_rmp_named(&B5::default()).len() + ser_rmp_compact(&B5::default()).len()
        + ser_rmp_named(&B6::default()).len() + ser_rmp_compact(&B6::default()).len()
        + ser_rmp_named(std::hint::black_box(&bm)).len() + ser_rmp_compact(std::hint::black_box(&vec![1u64, 2])).len()
        + ser_rmp_named(&s).len() + ser_rmp_compact(&s).len() + ser_rmp_owned(&s).len()
        + ser_rmp_named(&db).len() + ser_rmp_compact(&db).len() + ser_rmp_owned(&db).len() + ser_rmp_named(&tw).len() + ser_rmp_compact(&tw).len() + ser_rmp_owned(&tw).len() + ser_rmp_named(&twe).len() + ser_rmp_compact(&twe).len() + ser_rmp_owned(&twe).len();
    type OwnSe = rmp_serde::Serializer<Vec<u8>, rmp_serde::config::StructMapConfig<rmp_serde::config::DefaultConfig>>;
    let f1: fn(&'static mut OwnSe, &'static Vec<Entry272>) -> Result<(), rmp_serde::encode::Error> =
        <&'static mut OwnSe as Serializer>::collect_seq;
    let f2: fn(&mut Vec<u8>, u64) -> Result<rmp::Marker, rmp::encode::ValueWriteError> =
        rmp::encode::write_uint::<Vec<u8>>;
    let f3: fn(&'static SlabWire, &'static mut OwnSe) -> Result<(), rmp_serde::encode::Error> =
        <SlabWire as Serialize>::serialize;
    let f4: fn(&'static DbOrderWithPriority, &'static mut OwnSe) -> Result<(), rmp_serde::encode::Error> =
        <DbOrderWithPriority as Serialize>::serialize;
    let f5: fn(&'static TwapTrackerWire, &'static mut OwnSe) -> Result<(), rmp_serde::encode::Error> = <TwapTrackerWire as Serialize>::serialize;
    let f6: fn(&'static mut OwnSe, &'static Vec<HeapElem>) -> Result<(), rmp_serde::encode::Error> = <&'static mut OwnSe as Serializer>::collect_seq;
    let f9: fn(&'static TwapTrackerExt, &'static mut OwnSe) -> Result<(), rmp_serde::encode::Error> = <TwapTrackerExt as Serialize>::serialize;
    std::hint::black_box((f1, f2, f3, f4, f5, f6, f9));
    let bk = std::hint::black_box(orderbook_rmp_wave3::Book {
        oid_to_key: orderbook_rmp_wave3::OidToKey([1; 7]),
        cloid_tracker: orderbook_rmp_wave3::CloidTracker(std::cell::Cell::new(2), [2; 8]),
        bod: orderbook_rmp_wave3::BookOrders([3; 5]),
        halfs: orderbook_rmp_wave3::SideMap([4; 8]),
        user_states: orderbook_rmp_wave3::ExtHybridMap::Deque(std::collections::VecDeque::new()),
        last_trade_px: orderbook_rmp_wave3::Px(5),
        asset: 6,
        total_sz: orderbook_rmp_wave3::Sz(7),
    });
    n += ser_rmp_named(&orderbook_rmp_wave3::ProbeU64).len() + ser_rmp_owned(&orderbook_rmp_wave3::ProbeU64).len() + ser_rmp_named(&bk).len() + ser_rmp_compact(&bk).len() + ser_rmp_owned(&bk).len();
    let f_bk_own: fn(&'static orderbook_rmp_wave3::Book, &'static mut OwnSe) -> Result<(), rmp_serde::encode::Error> =
        <orderbook_rmp_wave3::Book as Serialize>::serialize;
    let f_ws_own: fn(&mut Vec<u8>, &str) -> Result<(), rmp::encode::ValueWriteError> =
        rmp::encode::write_str::<Vec<u8>>;
    std::hint::black_box((f_bk_own, f_ws_own));
    let bkd = std::hint::black_box(orderbook_rmp_wave3::BookDirect {
        oid_to_key: orderbook_rmp_wave3::OidToKey([1; 7]),
        cloid_tracker: orderbook_rmp_wave3::CloidTracker(std::cell::Cell::new(2), [2; 8]),
        bod: orderbook_rmp_wave3::BookOrdersDirect([3; 5]),
        halfs: orderbook_rmp_wave3::SideMap([4; 8]),
        user_states: orderbook_rmp_wave3::ExtHybridMap::Deque(std::collections::VecDeque::new()),
        last_trade_px: orderbook_rmp_wave3::Px(5),
        asset: 6,
        total_sz: orderbook_rmp_wave3::Sz(7),
    });
    n += ser_rmp_named(&bkd).len() + ser_rmp_compact(&bkd).len() + ser_rmp_owned(&bkd).len() + ser_json_pretty(&bkd).len() + ser_json_pretty(std::hint::black_box(&orderbook_rmp_wave3::Company{ca:orderbook_rmp_wave3::SideMap([1;8]),cb:2,cc:orderbook_rmp_wave3::Px(3),cd:orderbook_rmp_wave3::Sz(4)})).len() + ser_json_pretty(std::hint::black_box(&orderbook_rmp_wave3::Company2{da:orderbook_rmp_wave3::SideMap([1;8]),db:2,dc:orderbook_rmp_wave3::Px(3),dd:orderbook_rmp_wave3::Sz(4)})).len();
    let f_bkd_own: fn(&'static orderbook_rmp_wave3::BookDirect, &'static mut OwnSe) -> Result<(), rmp_serde::encode::Error> =
        <orderbook_rmp_wave3::BookDirect as Serialize>::serialize;
    let f_bod_own: fn(&'static orderbook_rmp_wave3::BookOrdersDirect, &'static mut OwnSe) -> Result<(), rmp_serde::encode::Error> =
        <orderbook_rmp_wave3::BookOrdersDirect as Serialize>::serialize;
    std::hint::black_box((f_bkd_own, f_bod_own));


    let mut v1: Vec<u64> = Vec::new(); v1.reserve(n);
    let mut v2: Vec<[u8; 3]> = Vec::new(); v2.reserve(n);
    n += v1.capacity() + v2.capacity();
    std::process::exit(n as i32 & 1);
}
