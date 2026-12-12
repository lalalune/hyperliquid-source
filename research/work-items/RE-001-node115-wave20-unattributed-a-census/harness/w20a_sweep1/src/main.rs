//! Wave-20 unattributed-a sweep harness (independently authored, MIT).
//! Instantiates sysroot generics (fmt, Vec, VecDeque, BTreeMap, HashMap, drop glue)
//! over element layouts not covered by earlier sweeps, so that compiled bodies can be
//! compared against uncovered node #115 FDEs. No Hyperliquid code or types.
#![forbid(unsafe_code)]
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt::Debug;
use std::hint::black_box;
use std::sync::Arc;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn ex_dbg<T: Debug>(x: T) {
    black_box(format!("{:?}", x));
    black_box(format!("{:#?}", &x));
}

#[inline(never)]
fn ex_disp<T: std::fmt::Display>(x: T) {
    black_box(x.to_string());
    black_box(format!("{} {}", x, &x));
}

#[inline(never)]
fn ex_vec<T: Clone + PartialEq + Debug>(v: Vec<T>, x: T) {
    let mut a = v.clone();
    a.extend_from_slice(&v);
    a.insert(1.min(a.len()), x.clone());
    a.push(x.clone());
    let _ = black_box(a.remove(0));
    a.dedup();
    a.retain(|y| y != &x);
    a.truncate(5);
    let b: Vec<T> = a.drain(..1.min(a.len())).collect();
    let c: Vec<T> = v.into_iter().rev().collect();
    let d = c.to_vec();
    let _ = black_box(d.contains(&x));
    a.resize(8, x);
    a.shrink_to_fit();
    black_box((a, b, c, d));
}

#[inline(never)]
fn ex_btree<K: Ord + Clone + Debug, V: Clone + Debug>(pairs: Vec<(K, V)>, k_mid: K) {
    let mut m: BTreeMap<K, V> = BTreeMap::new();
    for (k, v) in pairs.iter() {
        m.insert(k.clone(), v.clone());
    }
    let _ = black_box(m.get(&k_mid));
    let _ = black_box(m.range(..&k_mid).count());
    let _ = black_box(m.iter().rev().next());
    let _ = black_box(m.keys().count() + m.values().count());
    let m2 = m.clone();
    let _ = black_box(m.remove(&k_mid));
    let _ = black_box((m.first_key_value(), m.last_key_value()));
    black_box(format!("{:?}", m2));
    let _ = black_box(m2.into_iter().count());
    let s: BTreeSet<K> = pairs.into_iter().map(|(k, _)| k).collect();
    let _ = black_box((s.contains(&k_mid), s.iter().next(), s.clone()));
    black_box(m);
}

#[inline(never)]
fn ex_hash<K: std::hash::Hash + Eq + Clone, V: Clone>(pairs: Vec<(K, V)>, k: K) {
    let mut m: HashMap<K, V> = HashMap::new();
    for (a, b) in pairs.iter() {
        m.insert(a.clone(), b.clone());
    }
    let _ = black_box(m.get(&k));
    let m2 = m.clone();
    let _ = black_box(m.remove(&k));
    m.retain(|_, _| black_box(true));
    let _ = black_box(m2.into_iter().count());
    let s: HashSet<K> = pairs.into_iter().map(|(a, _)| a).collect();
    black_box((s, m));
}

#[inline(never)]
fn ex_deque<T: Clone>(items: Vec<T>) {
    let mut d: VecDeque<T> = items.iter().cloned().collect();
    d.push_front(items[0].clone());
    d.push_back(items[0].clone());
    let _ = black_box(d.pop_front());
    let _ = black_box(d.pop_back());
    d.truncate(4);
    let d2 = d.clone();
    let _ = black_box(d.iter().count());
    let v: Vec<T> = d2.into_iter().collect();
    black_box((d, v));
}

#[inline(never)]
fn ex_drop<T>(x: T) {
    drop(black_box(x));
}

fn s(i: u32) -> String {
    format!("s{}", i)
}

fn main() {
    // fmt sweeps
    ex_dbg(1u8);
    ex_dbg(1u16);
    ex_dbg(1u32);
    ex_dbg(1u64);
    ex_dbg(1u128);
    ex_dbg(1usize);
    ex_dbg(1i8);
    ex_dbg(1i16);
    ex_dbg(1i32);
    ex_dbg(1i64);
    ex_dbg(1i128);
    ex_dbg(1isize);
    ex_dbg(1.5f64);
    ex_dbg(1.5f32);
    ex_dbg(true);
    ex_dbg('c');
    ex_dbg("str");
    ex_dbg(String::from("x"));
    ex_dbg(&&1u64);
    ex_dbg(&&1u32);
    ex_dbg(&&1i64);
    ex_dbg(&&1usize);
    ex_dbg(Some(1u64));
    ex_dbg(Some(1u32));
    ex_dbg(Some(1i64));
    ex_dbg(Some(1usize));
    ex_dbg(Some(1u8));
    ex_dbg(Some(true));
    ex_dbg(Some(String::from("x")));
    ex_dbg(Some(1.5f64));
    ex_dbg(Some([1u8; 20]));
    ex_dbg(Some((1u64, 2u64)));
    ex_dbg(vec![1u8; 3]);
    ex_dbg(vec![1u32; 3]);
    ex_dbg(vec![1u64; 3]);
    ex_dbg(vec![1i64; 3]);
    ex_dbg(vec![1usize; 3]);
    ex_dbg(vec![String::from("x")]);
    ex_dbg(vec![(1u64, 2u64)]);
    ex_dbg(vec![[1u8; 20]]);
    ex_dbg(vec![1.5f64; 3]);
    ex_dbg([1u8; 20]);
    ex_dbg([1u8; 32]);
    ex_dbg([1u8; 4]);
    ex_dbg([1u64; 4]);
    ex_dbg((1u64, 2u64));
    ex_dbg((1u32, 2u64));
    ex_dbg((1u64, String::from("x")));
    ex_dbg((String::from("x"), 1u64));
    ex_dbg((1u64, 2u64, 3u64));
    ex_dbg(Ok::<u64, String>(1));
    ex_dbg(Err::<(), String>(String::from("e")));
    ex_dbg(Box::new(1u64));
    ex_dbg(Arc::new(String::from("x")));
    ex_dbg(());
    ex_disp(1u8);
    ex_disp(1u16);
    ex_disp(1u32);
    ex_disp(1u64);
    ex_disp(1u128);
    ex_disp(1usize);
    ex_disp(1i32);
    ex_disp(1i64);
    ex_disp(1i128);
    ex_disp(1.5f64);
    ex_disp(1.5f32);
    ex_disp(true);
    ex_disp('c');
    ex_disp("str");
    ex_disp(String::from("x"));
    ex_disp(&&1u64);

    // Vec sweeps over Copy layouts and common Drop element types
    ex_vec(vec![1u8; 9], 2);
    ex_vec(vec![1u16; 9], 2);
    ex_vec(vec![1u32; 9], 2);
    ex_vec(vec![1u64; 9], 2);
    ex_vec(vec![1u128; 9], 2);
    ex_vec(vec![1i64; 9], 2);
    ex_vec(vec![1usize; 9], 2);
    ex_vec(vec![1.0f64; 9], 2.0);
    ex_vec(vec![[1u8; 20]; 9], [2u8; 20]);
    ex_vec(vec![[1u8; 32]; 9], [2u8; 32]);
    ex_vec(vec![(1u64, 1u64); 9], (2, 2));
    ex_vec(vec![(1u32, 1u64); 9], (2, 2));
    ex_vec(vec![(1u64, 1u32); 9], (2, 2));
    ex_vec(vec![(1u64, 1u64, 1u64); 9], (2, 2, 2));
    ex_vec(vec![([1u8; 20], 1u64); 9], ([2u8; 20], 2));
    ex_vec(vec![(1u64, [1u8; 20]); 9], (2, [2u8; 20]));
    ex_vec(vec![[1u64; 4]; 9], [2u64; 4]);
    ex_vec(vec![[1u64; 5]; 9], [2u64; 5]);
    ex_vec(vec![[1u64; 6]; 9], [2u64; 6]);
    ex_vec(vec![[1u64; 8]; 9], [2u64; 8]);
    ex_vec(vec![String::from("a"); 9], String::from("b"));
    ex_vec(vec![vec![1u8]; 9], vec![2u8]);
    ex_vec(vec![vec![1u64]; 9], vec![2u64]);
    ex_vec(vec![(String::from("a"), 1u64); 9], (String::from("b"), 2));
    ex_vec(vec![(1u64, String::from("a")); 9], (2, String::from("b")));
    ex_vec(vec![(String::from("a"), String::from("a")); 9], (String::from("b"), String::from("b")));
    ex_vec(vec![Some(String::from("a")); 9], None);
    ex_vec(vec![Some(1u64); 9], None);

    // BTreeMap sweeps: String/u64/u32/[u8;20]/[u8;32] keys x small/medium values
    let ks: Vec<String> = (0..24).map(s).collect();
    macro_rules! bt {
        ($ks:expr, $mid:expr, $val:expr) => {
            ex_btree($ks.iter().cloned().map(|k| (k, $val)).collect(), $mid);
        };
    }
    bt!(ks, s(12), ());
    bt!(ks, s(12), 1u8);
    bt!(ks, s(12), true);
    bt!(ks, s(12), 1u16);
    bt!(ks, s(12), 1u32);
    bt!(ks, s(12), 1i64);
    bt!(ks, s(12), 1.5f64);
    bt!(ks, s(12), 1u128);
    bt!(ks, s(12), (1u64, 1u64));
    bt!(ks, s(12), [1u8; 20]);
    bt!(ks, s(12), [1u8; 32]);
    bt!(ks, s(12), vec![1u8]);
    bt!(ks, s(12), vec![1u64]);
    bt!(ks, s(12), vec![s(1)]);
    bt!(ks, s(12), String::from("v"));
    bt!(ks, s(12), Some(String::from("v")));
    bt!(ks, s(12), (String::from("v"), 1u64));
    bt!(ks, s(12), BTreeMap::<String, String>::new());
    bt!(ks, s(12), BTreeSet::<String>::new());
    bt!(ks, s(12), BTreeMap::<u64, u64>::new());
    let u64s: Vec<u64> = (0..24).collect();
    bt!(u64s, 12u64, 1u8);
    bt!(u64s, 12u64, true);
    bt!(u64s, 12u64, 1u16);
    bt!(u64s, 12u64, 1u32);
    bt!(u64s, 12u64, 1.5f64);
    bt!(u64s, 12u64, [1u8; 20]);
    bt!(u64s, 12u64, [1u8; 32]);
    bt!(u64s, 12u64, vec![1u8]);
    bt!(u64s, 12u64, vec![1u64]);
    bt!(u64s, 12u64, vec![s(1)]);
    bt!(u64s, 12u64, (1u64, 1u64));
    bt!(u64s, 12u64, (1u64, 1u64, 1u64));
    bt!(u64s, 12u64, Some(String::from("v")));
    bt!(u64s, 12u64, BTreeSet::<u64>::new());
    bt!(u64s, 12u64, BTreeMap::<u64, u64>::new());
    bt!(u64s, 12u64, Arc::new(1u64));
    let u32s: Vec<u32> = (0..24).collect();
    bt!(u32s, 12u32, ());
    bt!(u32s, 12u32, 1u8);
    bt!(u32s, 12u32, 1u32);
    bt!(u32s, 12u32, String::from("v"));
    bt!(u32s, 12u32, vec![1u64]);
    bt!(u32s, 12u32, [1u64; 2]);
    let a20: Vec<[u8; 20]> = (0..24u8).map(|i| [i; 20]).collect();
    bt!(a20, [12u8; 20], 1u8);
    bt!(a20, [12u8; 20], true);
    bt!(a20, [12u8; 20], 1u32);
    bt!(a20, [12u8; 20], String::from("v"));
    bt!(a20, [12u8; 20], vec![1u64]);
    bt!(a20, [12u8; 20], (1u64, 1u64));
    bt!(a20, [12u8; 20], BTreeSet::<u64>::new());
    let a32: Vec<[u8; 32]> = (0..24u8).map(|i| [i; 32]).collect();
    bt!(a32, [12u8; 32], ());
    bt!(a32, [12u8; 32], 1u64);
    bt!(a32, [12u8; 32], String::from("v"));
    bt!(a32, [12u8; 32], vec![1u8]);

    // HashMap sweeps (std RandomState)
    macro_rules! hm {
        ($ks:expr, $k:expr, $val:expr) => {
            ex_hash($ks.iter().cloned().map(|k| (k, $val)).collect(), $k);
        };
    }
    hm!(ks, s(3), 1u64);
    hm!(ks, s(3), String::from("v"));
    hm!(ks, s(3), ());
    hm!(ks, s(3), vec![1u8]);
    hm!(u64s, 3u64, 1u64);
    hm!(u64s, 3u64, String::from("v"));
    hm!(u64s, 3u64, ());
    hm!(u32s, 3u32, 1u64);
    hm!(a20, [3u8; 20], 1u64);
    hm!(a20, [3u8; 20], ());
    hm!(a20, [3u8; 20], String::from("v"));
    hm!(a32, [3u8; 32], 1u64);

    // VecDeque sweeps
    ex_deque(vec![1u8; 9]);
    ex_deque(vec![1u32; 9]);
    ex_deque(vec![1u64; 9]);
    ex_deque(vec![1u128; 9]);
    ex_deque(vec![[1u8; 20]; 9]);
    ex_deque(vec![[1u8; 32]; 9]);
    ex_deque(vec![(1u64, 1u64); 9]);
    ex_deque(vec![String::from("a"); 9]);
    ex_deque(vec![vec![1u8]; 9]);
    ex_deque(vec![(String::from("a"), String::from("b")); 9]);
    ex_deque(vec![(1u64, String::from("a")); 9]);
    ex_deque(vec![Arc::new(1u64); 9]);
    ex_deque(vec![Box::new(1u64); 9]);

    // drop glue for common std compositions
    ex_drop(vec![vec![1u8]]);
    ex_drop(vec![vec![1u64]]);
    ex_drop(vec![vec![s(1)]]);
    ex_drop(vec![Some(s(1))]);
    ex_drop(Some(vec![s(1)]));
    ex_drop(Some(vec![1u8]));
    ex_drop((s(1), s(2)));
    ex_drop((s(1), s(2), s(3)));
    ex_drop((s(1), vec![1u8]));
    ex_drop((vec![1u8], vec![1u8]));
    ex_drop(vec![(s(1), vec![1u8])]);
    ex_drop(vec![(s(1), vec![s(1)])]);
    ex_drop(Box::new(s(1)));
    ex_drop(Box::new(vec![1u64]));
    ex_drop(Arc::new(vec![1u64]));
    ex_drop(Arc::new(s(1)));
    ex_drop(Arc::new(vec![s(1)]));
    ex_drop(Box::new(std::io::Error::other("e")) as Box<dyn std::error::Error + Send + Sync>);
    ex_drop(Ok::<String, std::io::Error>(s(1)));
    ex_drop(Ok::<Vec<u8>, std::io::Error>(vec![1u8]));
    ex_drop(Some(Box::new(s(1))));
    ex_drop(Some(Arc::new(s(1))));
    ex_drop(vec![Arc::new(s(1))]);
    ex_drop(vec![Box::new(s(1))]);
    ex_drop(HashMap::<String, Vec<String>>::new());
    ex_drop(HashMap::<u64, Vec<u64>>::new());
    ex_drop(BTreeMap::<String, Vec<String>>::new());
    ex_drop(BTreeMap::<u64, Vec<u64>>::new());
    ex_drop(VecDeque::<Vec<u8>>::new());
    ex_drop(vec![HashMap::<String, String>::new()]);
    ex_drop(vec![BTreeMap::<String, String>::new()]);
    ex_drop(Some(HashMap::<String, String>::new()));
}
