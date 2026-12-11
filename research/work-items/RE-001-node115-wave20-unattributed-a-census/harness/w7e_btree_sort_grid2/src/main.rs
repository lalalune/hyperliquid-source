use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn ex_sort<T: Ord + Clone>(mut v: Vec<T>) {
    let mut v2 = v.clone();
    v.sort();
    v2.sort_unstable();
    v.dedup();
    let _ = black_box(v.binary_search(&v2[0]));
    black_box((v, v2));
}

#[inline(never)]
fn ex_btree<K: Ord + Clone, V: Clone>(pairs: Vec<(K, V)>, k_mid: K) {
    let mut m: BTreeMap<K, V> = pairs.iter().cloned().collect();
    for (k, v) in pairs.iter() {
        m.entry(k.clone()).or_insert_with(|| v.clone());
    }
    let _ = black_box(m.range(..&k_mid).count());
    let mut r = m.split_off(&k_mid);
    m.append(&mut r);
    m.retain(|k, _| k <= &k_mid);
    let m2 = m.clone();
    let _ = black_box((m.pop_first(), m.pop_last(), m.remove(&k_mid)));
    let _ = black_box(m2.into_iter().count());
    let mut s: BTreeSet<K> = pairs.into_iter().map(|(k, _)| k).collect();
    let mut sr = s.split_off(&k_mid);
    s.append(&mut sr);
    s.retain(|k| k <= &k_mid);
    let _ = black_box((s.remove(&k_mid), s.pop_first(), s.pop_last(), s.clone()));
}

#[inline(never)]
fn ex_deque<T: Clone>(items: Vec<T>) {
    let mut d: VecDeque<T> = VecDeque::with_capacity(items.len());
    for (i, x) in items.iter().enumerate() {
        if i % 2 == 0 { d.push_back(x.clone()); } else { d.push_front(x.clone()); }
    }
    d.reserve(64);
    d.rotate_left(1.min(d.len()));
    let _ = black_box(d.make_contiguous().len());
    if d.len() > 2 {
        let _ = black_box(d.remove(1));
        d.insert(1, items[0].clone());
    }
    let mut d2 = d.clone();
    d2.retain(|_| black_box(true));
    let _ = black_box((d.pop_front(), d.pop_back(), d.drain(..).count()));
    d2.shrink_to_fit();
    black_box(d2);
}

fn main() {
    // Additional sort shapes
    ex_sort((0..32i32).rev().collect());
    ex_sort((0..32u64).rev().map(|i| (i, i % 2 == 0)).collect());
    ex_sort((0..32u64).rev().map(|i| (i, -(i as i64))).collect());
    ex_sort((0..32i64).rev().map(|i| (i, i * 2)).collect());
    ex_sort((0..32i64).rev().map(|i| (i, i as u32)).collect());
    ex_sort((0..32u32).rev().map(|i| (i, i + 1, i + 2)).collect());
    ex_sort((0..32u8).rev().map(|i| ([i; 20], i as u32)).collect());
    ex_sort((0..32u8).rev().map(|i| ([i; 20], i as i64)).collect());
    ex_sort((0..32u8).rev().map(|i| ([i; 20], format!("a{}", i))).collect());
    ex_sort((0..32u32).rev().map(|i| (format!("s{}", i), i)).collect());
    ex_sort((0..32i64).rev().map(|i| (format!("s{}", i), i)).collect());
    ex_sort((0..32u8).rev().map(|i| ([i; 32], i as u32)).collect());
    ex_sort((0..32u64).rev().map(|i| (i as u128, i)).collect());
    ex_sort((0..32u64).rev().map(|i| (i, i as u128)).collect());
    ex_sort((0..32usize).rev().map(|i| (i, i as u64)).collect());
    ex_sort((0..32u64).rev().map(|i| (i, i as usize)).collect());
    ex_sort((0..32u8).rev().map(|i| (i, i ^ 3)).collect());
    ex_sort((0..32u16).rev().map(|i| (i, i ^ 3)).collect());
    ex_sort((0..32u64).rev().map(|i| (i, vec![i as u8; 4])).collect());
    ex_sort((0..32u8).rev().map(|i| ([i; 20], [i; 20])).collect());

    macro_rules! bt {
        ($ks:expr, $mid:expr, $val:expr) => {
            ex_btree($ks.iter().cloned().map(|k| (k, $val)).collect(), $mid);
        };
    }

    let u8s: Vec<u8> = (0..24).collect();
    let u16s: Vec<u16> = (0..24).collect();
    let i32s: Vec<i32> = (0..24).collect();
    let i64s: Vec<i64> = (0..24).collect();
    let uszs: Vec<usize> = (0..24).collect();
    let u128s: Vec<u128> = (0..24).collect();
    let u64s: Vec<u64> = (0..24).collect();
    let addrs: Vec<[u8; 20]> = (0..24u8).map(|i| [i; 20]).collect();

    bt!(u8s, 12u8, ());
    bt!(u8s, 12u8, 1u64);
    bt!(u8s, 12u8, String::from("v"));
    bt!(u16s, 12u16, ());
    bt!(u16s, 12u16, 1u64);
    bt!(u16s, 12u16, [1u64; 2]);
    bt!(u16s, 12u16, [1u64; 4]);
    bt!(u16s, 12u16, String::from("v"));
    bt!(i32s, 12i32, 1u64);
    bt!(i64s, 12i64, ());
    bt!(i64s, 12i64, 1u64);
    bt!(i64s, 12i64, [1u64; 2]);
    bt!(i64s, 12i64, [1u64; 4]);
    bt!(i64s, 12i64, String::from("v"));
    bt!(uszs, 12usize, ());
    bt!(uszs, 12usize, 1u64);
    bt!(uszs, 12usize, [1u64; 2]);
    bt!(uszs, 12usize, [1u64; 4]);
    bt!(uszs, 12usize, String::from("v"));
    bt!(uszs, 12usize, vec![1u8; 8]);
    bt!(u128s, 12u128, ());
    bt!(u128s, 12u128, 1u64);
    bt!(u128s, 12u128, [1u64; 2]);
    bt!(u128s, 12u128, String::from("v"));

    // Additional high-frequency composite keys in Hyperliquid
    let k_au32: Vec<([u8; 20], u32)> = (0..24u8).map(|i| ([i; 20], i as u32)).collect();
    let k_au16: Vec<([u8; 20], u16)> = (0..24u8).map(|i| ([i; 20], i as u16)).collect();
    let k_aa: Vec<([u8; 20], [u8; 20])> = (0..24u8).map(|i| ([i; 20], [i + 1; 20])).collect();
    let k_astr: Vec<([u8; 20], String)> = (0..24u8).map(|i| ([i; 20], format!("s{}", i))).collect();
    let k_u32u32: Vec<(u32, u32)> = (0..24).map(|i| (i, i + 1)).collect();
    let k_u32u64: Vec<(u32, u64)> = (0..24).map(|i| (i, i as u64)).collect();
    let k_u64u32: Vec<(u64, u32)> = (0..24).map(|i| (i, i as u32)).collect();
    let k_u64a: Vec<(u64, [u8; 20])> = (0..24u8).map(|i| (i as u64, [i; 20])).collect();
    let k_u64s: Vec<(u64, String)> = (0..24).map(|i| (i, format!("s{}", i))).collect();
    let k_su64: Vec<(String, u64)> = (0..24).map(|i| (format!("s{}", i), i)).collect();
    let k_ss: Vec<(String, String)> = (0..24).map(|i| (format!("a{}", i), format!("b{}", i))).collect();
    let k_h64: Vec<([u8; 32], u64)> = (0..24u8).map(|i| ([i; 32], i as u64)).collect();

    bt!(k_au32, ([12u8; 20], 12), ());
    bt!(k_au32, ([12u8; 20], 12), 1u64);
    bt!(k_au32, ([12u8; 20], 12), [1u64; 2]);
    bt!(k_au32, ([12u8; 20], 12), [1u64; 4]);
    bt!(k_au16, ([12u8; 20], 12), 1u64);
    bt!(k_aa, ([12u8; 20], [13u8; 20]), ());
    bt!(k_aa, ([12u8; 20], [13u8; 20]), 1u64);
    bt!(k_astr, ([12u8; 20], String::from("s12")), 1u64);
    bt!(k_u32u32, (12, 13), ());
    bt!(k_u32u32, (12, 13), 1u64);
    bt!(k_u32u64, (12, 12), ());
    bt!(k_u32u64, (12, 12), 1u64);
    bt!(k_u64u32, (12, 12), ());
    bt!(k_u64u32, (12, 12), 1u64);
    bt!(k_u64a, (12, [12u8; 20]), ());
    bt!(k_u64a, (12, [12u8; 20]), 1u64);
    bt!(k_u64s, (12, String::from("s12")), 1u64);
    bt!(k_su64, (String::from("s12"), 12), 1u64);
    bt!(k_ss, (String::from("a12"), String::from("b12")), ());
    bt!(k_ss, (String::from("a12"), String::from("b12")), 1u64);
    bt!(k_h64, ([12u8; 32], 12), 1u64);

    // Large Copy/Drop value layouts on u64 & [u8; 20]
    bt!(u64s, 12u64, [1u64; 5]);
    bt!(u64s, 12u64, [1u64; 7]);
    bt!(u64s, 12u64, [1u64; 10]);
    bt!(u64s, 12u64, [1u64; 12]);
    bt!(u64s, 12u64, [1u64; 16]);
    bt!(u64s, 12u64, (String::from("s"), [1u64; 2]));
    bt!(u64s, 12u64, (String::from("s"), [1u64; 4]));
    bt!(addrs, [12u8; 20], [1u64; 5]);
    bt!(addrs, [12u8; 20], [1u64; 8]);
    bt!(addrs, [12u8; 20], [1u64; 12]);
    bt!(addrs, [12u8; 20], (String::from("s"), [1u64; 2]));
    bt!(addrs, [12u8; 20], (String::from("s"), [1u64; 4]));
    bt!(addrs, [12u8; 20], BTreeMap::<u32, u64>::new());
    bt!(addrs, [12u8; 20], BTreeMap::<String, u64>::new());

    // Extra VecDeque shapes
    ex_deque(vec![(1u32, 2u64); 16]);
    ex_deque(vec![(1u64, 2u32); 16]);
    ex_deque(vec![(1u128, 2u64); 16]);
    ex_deque(vec![([1u8; 20], 1u128); 16]);
    ex_deque(vec![([1u8; 32], 1u64); 16]);
    ex_deque(vec![(String::from("s"), 1u64); 16]);
    ex_deque(vec![(1u64, [1u8; 20]); 16]);
    ex_deque(vec![[1u64; 5]; 16]);
    ex_deque(vec![[1u64; 7]; 16]);
    ex_deque(vec![[1u64; 10]; 16]);
    ex_deque(vec![[1u64; 12]; 16]);
    ex_deque(vec![[1u64; 16]; 16]);
    ex_deque(vec![(String::from("s"), [1u64; 3]); 16]);
    ex_deque(vec![(String::from("s"), [1u64; 6]); 16]);
}
