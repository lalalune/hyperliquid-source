use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, Hash};
use std::hint::black_box;
use std::sync::{Arc, LazyLock, Mutex, OnceLock, RwLock};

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

#[inline(never)]
fn ex_maps<K: Eq + Hash + Ord + Clone, V: Clone, S: BuildHasher + Default + Clone>(pairs: Vec<(K, V)>) {
    let mut hm: HashMap<K, V, S> = HashMap::with_hasher(S::default());
    let mut hb: hashbrown::HashMap<K, V, S> = hashbrown::HashMap::with_hasher(S::default());
    let mut im: indexmap::IndexMap<K, V, S> = indexmap::IndexMap::with_hasher(S::default());
    for (k, v) in &pairs {
        hm.insert(k.clone(), v.clone());
        hb.insert(k.clone(), v.clone());
        im.insert(k.clone(), v.clone());
    }
    hm.reserve(32);
    hb.reserve(32);
    im.reserve(32);
    if let Some((k0, v0)) = pairs.first() {
        hm.entry(k0.clone()).or_insert_with(|| v0.clone());
        hb.entry(k0.clone()).or_insert_with(|| v0.clone());
        im.entry(k0.clone()).or_insert_with(|| v0.clone());
        let _ = black_box((hm.remove(k0), hb.remove(k0), im.shift_remove(k0)));
    }
    im.sort_keys();
    im.sort_unstable_keys();
    let _ = black_box((hm.clone(), hb.clone(), im.clone()));
    hm.retain(|_, _| black_box(true));
    hb.retain(|_, _| black_box(true));
    im.retain(|_, _| black_box(true));
    let _ = black_box((hm.drain().count(), hb.drain().count(), im.drain(..).count()));
}

#[inline(never)]
fn ex_once_tls_arc() {
    static O1: OnceLock<BTreeMap<String, u64>> = OnceLock::new();
    static O2: OnceLock<HashMap<u64, String>> = OnceLock::new();
    static O3: OnceLock<Vec<u8>> = OnceLock::new();
    static O4: OnceLock<String> = OnceLock::new();
    static O5: OnceLock<Arc<RwLock<BTreeMap<u64, Vec<u8>>>>> = OnceLock::new();
    static L1: LazyLock<HashSet<[u8; 20]>> = LazyLock::new(|| HashSet::from([[1u8; 20]]));
    static L2: LazyLock<BTreeMap<[u8; 20], u64>> = LazyLock::new(|| BTreeMap::from([([2u8; 20], 9)]));
    static L3: LazyLock<Mutex<Vec<String>>> = LazyLock::new(|| Mutex::new(vec!["a".into()]));
    thread_local! {
        static TL1: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
        static TL2: std::cell::RefCell<HashMap<u64, u64>> = std::cell::RefCell::new(HashMap::new());
        static TL3: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
        static TL4: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }
    let _ = black_box(O1.get_or_init(|| BTreeMap::from([("k".into(), 1)])));
    let _ = black_box(O2.get_or_init(|| HashMap::from([(1, "v".into())])));
    let _ = black_box(O3.get_or_init(|| vec![1u8; 32]));
    let _ = black_box(O4.get_or_init(|| "hl".into()));
    let _ = black_box(O5.get_or_init(|| Arc::new(RwLock::new(BTreeMap::new()))));
    let _ = black_box((&*L1, &*L2, L3.lock().ok()));
    TL1.with(|c| c.borrow_mut().push(1));
    TL2.with(|c| c.borrow_mut().insert(1, 2));
    TL3.with(|c| c.borrow_mut().push_str("x"));
    TL4.with(|c| c.set(c.get() + 1));

    let mut bh = BinaryHeap::<(u64, u64)>::new();
    for i in 0..16u64 { bh.push((i, i ^ 7)); }
    black_box(bh.into_sorted_vec());
}

fn main() {
    ex_once_tls_arc();

    // 1. Sort matrix (28 high-frequency stdlib/HL key-value shapes)
    ex_sort((0..32u8).rev().collect());
    ex_sort((0..32u16).rev().collect());
    ex_sort((0..32u32).rev().collect());
    ex_sort((0..32u64).rev().collect());
    ex_sort((0..32i64).rev().collect());
    ex_sort((0..32u128).rev().collect());
    ex_sort((0..32usize).rev().collect());
    ex_sort((0..32u8).rev().map(|i| [i; 20]).collect());
    ex_sort((0..32u8).rev().map(|i| [i; 32]).collect());
    ex_sort((0..32u32).rev().map(|i| format!("k{:03}", i)).collect());
    ex_sort((0..32u64).rev().map(|i| (i, i * 3)).collect());
    ex_sort((0..32u64).rev().map(|i| (i, i as u32)).collect());
    ex_sort((0..32u32).rev().map(|i| (i, i as u64)).collect());
    ex_sort((0..32u32).rev().map(|i| (i, i ^ 5)).collect());
    ex_sort((0..32i64).rev().map(|i| (i, i as u64)).collect());
    ex_sort((0..32u64).rev().map(|i| (i, format!("s{}", i))).collect());
    ex_sort((0..32u64).rev().map(|i| (format!("s{}", i), i)).collect());
    ex_sort((0..32u64).rev().map(|i| (format!("a{}", i), format!("b{}", i))).collect());
    ex_sort((0..32u8).rev().map(|i| ([i; 20], i as u64)).collect());
    ex_sort((0..32u8).rev().map(|i| ([i; 20], i as u128)).collect());
    ex_sort((0..32u8).rev().map(|i| ([i; 32], i as u64)).collect());
    ex_sort((0..32u8).rev().map(|i| (i as u64, [i; 20])).collect());
    ex_sort((0..32u8).rev().map(|i| (i as u64, [i; 32])).collect());
    ex_sort((0..32u64).rev().map(|i| (i, i + 1, i + 2)).collect());
    ex_sort((0..32u64).rev().map(|i| (i, i + 1, i as u32)).collect());
    ex_sort((0..32u32).rev().map(|i| (i, format!("v{}", i))).collect());
    ex_sort((0..32u16).rev().map(|i| (i, i as u64)).collect());
    ex_sort((0..32u8).rev().map(|i| (i, i as u64)).collect());

    // 2. BTreeMap/BTreeSet matrix (~48 high-yield HL (K, V) layouts)
    let u64s: Vec<u64> = (0..24).collect();
    let u32s: Vec<u32> = (0..24).collect();
    let addrs: Vec<[u8; 20]> = (0..24u8).map(|i| [i; 20]).collect();
    let hashes: Vec<[u8; 32]> = (0..24u8).map(|i| [i; 32]).collect();
    let strs: Vec<String> = (0..24).map(|i| format!("k{:02}", i)).collect();

    macro_rules! bt {
        ($ks:expr, $mid:expr, $val:expr) => {
            ex_btree($ks.iter().cloned().map(|k| (k, $val)).collect(), $mid);
        };
    }
    bt!(u64s, 12u64, ());
    bt!(u64s, 12u64, true);
    bt!(u64s, 12u64, 1u32);
    bt!(u64s, 12u64, 1u64);
    bt!(u64s, 12u64, 1u128);
    bt!(u64s, 12u64, [1u8; 20]);
    bt!(u64s, 12u64, [1u8; 32]);
    bt!(u64s, 12u64, [1u64; 2]);
    bt!(u64s, 12u64, [1u64; 3]);
    bt!(u64s, 12u64, [1u64; 4]);
    bt!(u64s, 12u64, [1u64; 6]);
    bt!(u64s, 12u64, [1u64; 8]);
    bt!(u64s, 12u64, String::from("v"));
    bt!(u64s, 12u64, vec![1u8; 8]);
    bt!(u64s, 12u64, vec![1u64; 4]);
    bt!(u64s, 12u64, (1u64, String::from("v")));
    bt!(u64s, 12u64, BTreeMap::<u64, u64>::new());
    bt!(u64s, 12u64, BTreeSet::<u64>::new());
    bt!(u64s, 12u64, Option::<String>::Some("x".into()));

    bt!(u32s, 12u32, ());
    bt!(u32s, 12u32, 1u64);
    bt!(u32s, 12u32, [1u64; 2]);
    bt!(u32s, 12u32, [1u64; 4]);
    bt!(u32s, 12u32, String::from("v"));
    bt!(u32s, 12u32, vec![1u8; 8]);

    bt!(addrs, [12u8; 20], ());
    bt!(addrs, [12u8; 20], 1u64);
    bt!(addrs, [12u8; 20], 1u128);
    bt!(addrs, [12u8; 20], [1u8; 32]);
    bt!(addrs, [12u8; 20], [1u64; 2]);
    bt!(addrs, [12u8; 20], [1u64; 3]);
    bt!(addrs, [12u8; 20], [1u64; 4]);
    bt!(addrs, [12u8; 20], [1u64; 6]);
    bt!(addrs, [12u8; 20], String::from("v"));
    bt!(addrs, [12u8; 20], vec![1u8; 8]);
    bt!(addrs, [12u8; 20], BTreeMap::<u64, u64>::new());
    bt!(addrs, [12u8; 20], BTreeSet::<u64>::new());

    bt!(hashes, [12u8; 32], ());
    bt!(hashes, [12u8; 32], 1u64);
    bt!(hashes, [12u8; 32], [1u64; 2]);
    bt!(hashes, [12u8; 32], [1u64; 4]);
    bt!(hashes, [12u8; 32], vec![1u8; 8]);

    bt!(strs, String::from("k12"), ());
    bt!(strs, String::from("k12"), 1u64);
    bt!(strs, String::from("k12"), [1u64; 2]);
    bt!(strs, String::from("k12"), [1u64; 4]);
    bt!(strs, String::from("k12"), String::from("v"));
    bt!(strs, String::from("k12"), vec![1u8; 8]);

    let pairs_uu: Vec<(u64, u64)> = (0..24).map(|i| (i, i + 1)).collect();
    bt!(pairs_uu, (12, 13), ());
    bt!(pairs_uu, (12, 13), 1u64);
    bt!(pairs_uu, (12, 13), [1u64; 3]);
    let pairs_au: Vec<([u8; 20], u64)> = (0..24u8).map(|i| ([i; 20], i as u64)).collect();
    bt!(pairs_au, ([12u8; 20], 12), ());
    bt!(pairs_au, ([12u8; 20], 12), 1u64);
    bt!(pairs_au, ([12u8; 20], 12), [1u64; 4]);

    // 3. VecDeque matrix (22 shapes)
    ex_deque(vec![1u8; 16]);
    ex_deque(vec![1u32; 16]);
    ex_deque(vec![1u64; 16]);
    ex_deque(vec![1u128; 16]);
    ex_deque(vec![[1u8; 20]; 16]);
    ex_deque(vec![[1u8; 32]; 16]);
    ex_deque(vec![[1u64; 2]; 16]);
    ex_deque(vec![[1u64; 3]; 16]);
    ex_deque(vec![[1u64; 4]; 16]);
    ex_deque(vec![[1u64; 6]; 16]);
    ex_deque(vec![[1u64; 8]; 16]);
    ex_deque(vec![String::from("s"); 16]);
    ex_deque(vec![vec![1u8; 8]; 16]);
    ex_deque(vec![(1u64, 2u64); 16]);
    ex_deque(vec![(1u64, String::from("s")); 16]);
    ex_deque(vec![(1u64, vec![1u8; 8]); 16]);
    ex_deque(vec![([1u8; 20], 1u64); 16]);
    ex_deque(vec![(String::from("a"), String::from("b")); 16]);
    ex_deque(vec![(1u64, 2u64, 3u64); 16]);
    ex_deque(vec![vec![1u8; 16].into_boxed_slice(); 16]);
    ex_deque(vec![(String::from("s"), [1u64; 2]); 16]);
    ex_deque(vec![(String::from("s"), [1u64; 4]); 16]);

    // 4. HashMap + hashbrown 0.15.2 + IndexMap 2.7.1 (RandomState + foldhash + ahash + FxBuildHasher)
    macro_rules! hm_all {
        ($ks:expr, $val:expr) => {
            let v: Vec<_> = $ks.iter().cloned().map(|k| (k, $val)).collect();
            ex_maps::<_, _, std::collections::hash_map::RandomState>(v.clone());
            ex_maps::<_, _, foldhash::fast::RandomState>(v.clone());
            ex_maps::<_, _, ahash::RandomState>(v.clone());
            ex_maps::<_, _, rustc_hash::FxBuildHasher>(v);
        };
    }
    hm_all!(u64s, 1u64);
    hm_all!(u64s, [1u64; 3]);
    hm_all!(u64s, String::from("v"));
    hm_all!(u64s, vec![1u8; 8]);
    hm_all!(addrs, ());
    hm_all!(addrs, 1u64);
    hm_all!(addrs, 1u128);
    hm_all!(addrs, [1u64; 4]);
    hm_all!(addrs, String::from("v"));
    hm_all!(hashes, ());
    hm_all!(hashes, 1u64);
    hm_all!(hashes, vec![1u8; 8]);
    hm_all!(strs, ());
    hm_all!(strs, 1u64);
    hm_all!(strs, String::from("v"));
    hm_all!(strs, vec![1u8; 8]);
    hm_all!(pairs_uu, 1u64);
    hm_all!(pairs_au, 1u64);
}
