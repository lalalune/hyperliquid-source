use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, Hash};
use std::hint::black_box;
use std::sync::{Arc, LazyLock, Mutex, OnceLock, RwLock};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn ex_hb_im<K: Eq + Hash + Ord + Clone, V: Clone, S: BuildHasher + Default + Clone>(pairs: Vec<(K, V)>) {
    let mut hb: hashbrown::HashMap<K, V, S> = hashbrown::HashMap::with_hasher(S::default());
    let mut im: indexmap::IndexMap<K, V, S> = indexmap::IndexMap::with_hasher(S::default());
    let mut hs: hashbrown::HashSet<K, S> = hashbrown::HashSet::with_hasher(S::default());
    let mut is: indexmap::IndexSet<K, S> = indexmap::IndexSet::with_hasher(S::default());
    for (k, v) in &pairs {
        hb.insert(k.clone(), v.clone());
        im.insert(k.clone(), v.clone());
        hs.insert(k.clone());
        is.insert(k.clone());
    }
    hb.reserve(64);
    im.reserve(64);
    hs.reserve(64);
    is.reserve(64);
    if let Some((k0, v0)) = pairs.first() {
        hb.entry(k0.clone()).or_insert_with(|| v0.clone());
        im.entry(k0.clone()).or_insert_with(|| v0.clone());
        let _ = black_box((hb.remove(k0), im.swap_remove(k0), im.shift_remove(k0), hs.remove(k0), is.swap_remove(k0)));
    }
    im.sort_keys();
    is.sort();
    let _ = black_box((hb.clone(), im.clone(), hs.clone(), is.clone()));
    hb.retain(|_, _| black_box(true));
    im.retain(|_, _| black_box(true));
    let _ = black_box((hb.drain().count(), im.drain(..).count(), hs.drain().count(), is.drain(..).count()));
}

#[inline(never)]
fn ex_vec_arc_string<T: Clone + Send + Sync + 'static>(v: Vec<T>) {
    let mut v1 = v.clone();
    v1.reserve(64);
    v1.extend(v.iter().cloned());
    v1.retain(|_| black_box(true));
    let _ = black_box(v1.splice(0..1.min(v1.len()), v.iter().cloned()).count());
    let mut a = Arc::new(v1);
    let a2 = Arc::clone(&a);
    let _ = black_box(Arc::make_mut(&mut a).len());
    drop(a2);
    let _ = black_box(Arc::try_unwrap(a));
}

#[inline(never)]
fn ex_once_cell_and_tls() {
    static OC1: once_cell::sync::OnceCell<String> = once_cell::sync::OnceCell::new();
    static OC2: once_cell::sync::OnceCell<Vec<u8>> = once_cell::sync::OnceCell::new();
    static OC3: once_cell::sync::OnceCell<BTreeMap<String, u64>> = once_cell::sync::OnceCell::new();
    static OC4: once_cell::sync::OnceCell<HashMap<String, String>> = once_cell::sync::OnceCell::new();
    static OC5: once_cell::sync::OnceCell<u64> = once_cell::sync::OnceCell::new();
    static OL1: OnceLock<BTreeSet<[u8; 20]>> = OnceLock::new();
    static OL2: OnceLock<HashMap<[u8; 20], u64>> = OnceLock::new();
    static OL3: OnceLock<Vec<String>> = OnceLock::new();
    static OL4: OnceLock<usize> = OnceLock::new();
    static OL5: OnceLock<bool> = OnceLock::new();
    static OL6: OnceLock<parking_lot::RwLock<BTreeMap<String, u64>>> = OnceLock::new();
    static LL1: LazyLock<BTreeMap<String, String>> = LazyLock::new(|| BTreeMap::from([("a".into(), "b".into())]));
    static LL2: LazyLock<HashMap<String, usize>> = LazyLock::new(|| HashMap::from([("a".into(), 1)]));
    static LL3: LazyLock<Vec<u64>> = LazyLock::new(|| vec![1, 2, 3]);
    static LL4: LazyLock<String> = LazyLock::new(|| String::from("mainnet"));
    static LL5: LazyLock<parking_lot::Mutex<Vec<u8>>> = LazyLock::new(|| parking_lot::Mutex::new(vec![1]));
    static LL6: LazyLock<Mutex<HashMap<u64, u64>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
    static LL7: LazyLock<RwLock<HashSet<[u8; 20]>>> = LazyLock::new(|| RwLock::new(HashSet::new()));

    let _ = black_box(OC1.get_or_init(|| "a".into()));
    let _ = black_box(OC2.get_or_init(|| vec![1u8; 16]));
    let _ = black_box(OC3.get_or_init(BTreeMap::new));
    let _ = black_box(OC4.get_or_init(HashMap::new));
    let _ = black_box(OC5.get_or_init(|| 42));
    let _ = black_box(OL1.get_or_init(BTreeSet::new));
    let _ = black_box(OL2.get_or_init(HashMap::new));
    let _ = black_box(OL3.get_or_init(Vec::new));
    let _ = black_box(OL4.get_or_init(|| 8));
    let _ = black_box(OL5.get_or_init(|| true));
    let _ = black_box(OL6.get_or_init(|| parking_lot::RwLock::new(BTreeMap::new())));
    let _ = black_box((&*LL1, &*LL2, &*LL3, &*LL4, LL5.lock().len(), LL6.lock().ok(), LL7.read().ok()));

    thread_local! {
        static T1: std::cell::RefCell<Vec<u64>> = const { std::cell::RefCell::new(Vec::new()) };
        static T2: std::cell::RefCell<BTreeMap<u64, u64>> = const { std::cell::RefCell::new(BTreeMap::new()) };
        static T3: std::cell::RefCell<VecDeque<u64>> = const { std::cell::RefCell::new(VecDeque::new()) };
        static T4: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        static T5: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    T1.with(|c| c.borrow_mut().push(1));
    T2.with(|c| c.borrow_mut().insert(1, 2));
    T3.with(|c| c.borrow_mut().push_back(3));
    T4.with(|c| c.set(c.get() + 1));
    T5.with(|c| c.set(!c.get()));

    // String heavy methods (alloc/src/string.rs)
    let mut s = String::with_capacity(64);
    s.push_str("hyperliquid-node115-string-ops");
    s.insert_str(5, "-ins-");
    s.replace_range(5..10, "-rep-");
    s.retain(|c| c != 'z');
    let _ = black_box(s.drain(0..4).collect::<String>());
    let _ = black_box((s.replace("node", "n"), s.split('-').enumerate().count(), String::from_utf8(vec![65, 66, 67]), String::from_utf16(&[65, 66])));
}

fn main() {
    ex_once_cell_and_tls();

    // Vec/Arc across core layouts
    ex_vec_arc_string(vec![1u64; 16]);
    ex_vec_arc_string(vec![1u128; 16]);
    ex_vec_arc_string(vec![[1u8; 20]; 16]);
    ex_vec_arc_string(vec![[1u8; 32]; 16]);
    ex_vec_arc_string(vec![[1u64; 2]; 16]);
    ex_vec_arc_string(vec![[1u64; 4]; 16]);
    ex_vec_arc_string(vec![[1u64; 6]; 16]);
    ex_vec_arc_string(vec![[1u64; 8]; 16]);
    ex_vec_arc_string(vec![String::from("s"); 16]);
    ex_vec_arc_string(vec![vec![1u8; 8]; 16]);
    ex_vec_arc_string(vec![(1u64, String::from("s")); 16]);
    ex_vec_arc_string(vec![([1u8; 20], 1u64); 16]);

    // hashbrown 0.15.2 + indexmap 2.7.1 sweep on additional Copy + Drop shapes
    let u32s: Vec<u32> = (0..24).collect();
    let u64s: Vec<u64> = (0..24).collect();
    let u128s: Vec<u128> = (0..24).collect();
    let addrs: Vec<[u8; 20]> = (0..24u8).map(|i| [i; 20]).collect();
    let hashes: Vec<[u8; 32]> = (0..24u8).map(|i| [i; 32]).collect();
    let strs: Vec<String> = (0..24).map(|i| format!("k{:02}", i)).collect();

    macro_rules! hb_all {
        ($ks:expr, $val:expr) => {
            let v: Vec<_> = $ks.iter().cloned().map(|k| (k, $val)).collect();
            ex_hb_im::<_, _, foldhash::fast::RandomState>(v.clone());
            ex_hb_im::<_, _, std::collections::hash_map::RandomState>(v.clone());
            ex_hb_im::<_, _, rustc_hash::FxBuildHasher>(v.clone());
            ex_hb_im::<_, _, ahash::RandomState>(v);
        };
    }
    hb_all!(u32s, 1u64);
    hb_all!(u32s, String::from("v"));
    hb_all!(u64s, ());
    hb_all!(u64s, 1u32);
    hb_all!(u64s, 1u128);
    hb_all!(u64s, [1u64; 2]);
    hb_all!(u64s, [1u64; 4]);
    hb_all!(u64s, [1u64; 6]);
    hb_all!(u64s, (1u64, String::from("s")));
    hb_all!(u128s, 1u64);
    hb_all!(addrs, [1u8; 32]);
    hb_all!(addrs, [1u64; 2]);
    hb_all!(addrs, [1u64; 3]);
    hb_all!(addrs, [1u64; 6]);
    hb_all!(addrs, vec![1u8; 8]);
    hb_all!(addrs, BTreeMap::<u64, u64>::new());
    hb_all!(hashes, [1u64; 2]);
    hb_all!(hashes, [1u64; 4]);
    hb_all!(hashes, String::from("v"));
    hb_all!(strs, 1u32);
    hb_all!(strs, 1u128);
    hb_all!(strs, [1u64; 2]);
    hb_all!(strs, [1u64; 4]);
    hb_all!(strs, serde_json::Value::Null);
}
