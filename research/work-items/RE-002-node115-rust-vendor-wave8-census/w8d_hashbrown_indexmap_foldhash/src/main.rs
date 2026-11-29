use std::collections::HashMap;
use std::hash::{BuildHasher, Hash};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn ex_ht15<T: Clone>(items: Vec<T>) {
    let mut t = hashbrown::HashTable::<T>::with_capacity(items.len());
    for (i, x) in items.iter().enumerate() {
        let h = (i as u64).wrapping_mul(0x9e3779b97f4a7c15);
        t.insert_unique(h, x.clone(), |_| h);
    }
    t.reserve(64, |_| 0);
    let mut t2 = t.clone();
    t2.retain(|_| black_box(true));
    t2.shrink_to(4, |_| 0);
    let _ = black_box((t.drain().count(), t2.len()));
}

#[inline(never)]
fn ex_ht16<T: Clone>(items: Vec<T>) {
    let mut t = hashbrown_16::HashTable::<T>::with_capacity(items.len());
    for (i, x) in items.iter().enumerate() {
        let h = (i as u64).wrapping_mul(0x9e3779b97f4a7c15);
        t.insert_unique(h, x.clone(), |_| h);
    }
    t.reserve(64, |_| 0);
    let mut t2 = t.clone();
    t2.retain(|_| black_box(true));
    t2.shrink_to(4, |_| 0);
    let _ = black_box((t.drain().count(), t2.len()));
}

#[inline(never)]
fn ex_maps_fh<K: Eq + Hash + Ord + Clone, V: Clone, S: BuildHasher + Default + Clone>(pairs: Vec<(K, V)>) {
    let mut hm: HashMap<K, V, S> = HashMap::with_hasher(S::default());
    let mut hb: hashbrown::HashMap<K, V, S> = hashbrown::HashMap::with_hasher(S::default());
    let mut im: indexmap::IndexMap<K, V, S> = indexmap::IndexMap::with_hasher(S::default());
    for (k, v) in &pairs {
        hm.insert(k.clone(), v.clone());
        hb.insert(k.clone(), v.clone());
        im.insert(k.clone(), v.clone());
    }
    hm.reserve(48);
    hb.reserve(48);
    im.reserve(48);
    if let Some((k0, v0)) = pairs.first() {
        hm.entry(k0.clone()).or_insert_with(|| v0.clone());
        hb.entry(k0.clone()).or_insert_with(|| v0.clone());
        im.entry(k0.clone()).or_insert_with(|| v0.clone());
        let _ = black_box((hm.remove(k0), hb.remove(k0), im.swap_remove(k0), im.shift_remove(k0)));
    }
    im.sort_keys();
    let _ = black_box((hm.clone(), hb.clone(), im.clone()));
    let _ = black_box((hm.drain().count(), hb.drain().count(), im.drain(..).count()));
}

#[inline(never)]
fn ex_smallvec<A: smallvec::Array>(val: A::Item)
where
    A::Item: Clone,
{
    let mut sv = smallvec::SmallVec::<A>::new();
    for _ in 0..40 {
        sv.push(val.clone());
    }
    sv.insert(2, val.clone());
    let _ = black_box(sv.remove(1));
    sv.retain(|_| black_box(true));
    sv.reserve(64);
    let mut sv2 = sv.clone();
    sv2.shrink_to_fit();
    black_box((sv.into_vec(), sv2));
}

fn main() {
    // 1. Direct HashTable<T> layout grid for hashbrown 0.15.2 AND 0.16.1
    macro_rules! ht {
        ($v:expr) => {
            ex_ht15(vec![$v; 16]);
            ex_ht16(vec![$v; 16]);
        };
    }
    ht!(1u32);
    ht!(1u64);
    ht!([1u32; 3]);
    ht!([1u64; 2]);
    ht!([1u8; 20]);
    ht!([1u32; 5]);
    ht!([1u64; 3]);
    ht!([1u32; 7]);
    ht!([1u64; 4]);
    ht!([1u64; 5]);
    ht!([1u64; 6]);
    ht!([1u64; 7]);
    ht!([1u64; 8]);
    ht!([1u64; 9]);
    ht!([1u64; 10]);
    ht!([1u64; 12]);
    ht!([1u64; 14]);
    ht!([1u64; 16]);
    ht!([1u64; 20]);
    ht!([1u64; 24]);
    ht!((Box::new(1u64),));
    ht!((Box::new(1u64), 2u64));
    ht!(String::from("s"));
    ht!((String::from("s"), 1u64));
    ht!((String::from("s"), [1u64; 2]));
    ht!((String::from("s"), [1u64; 3]));
    ht!((String::from("s"), [1u64; 4]));
    ht!((String::from("s"), [1u64; 6]));
    ht!((String::from("s"), [1u64; 8]));
    ht!((String::from("s"), [1u64; 12]));
    ht!(1u128);
    ht!([1u128; 2]);
    ht!([1u128; 3]);

    // 2. HashMap / hashbrown 0.15.2 / IndexMap 2.7.1 with ONLY foldhash + std RandomState
    let u32s: Vec<u32> = (0..24).collect();
    let u64s: Vec<u64> = (0..24).collect();
    let addrs: Vec<[u8; 20]> = (0..24u8).map(|i| [i; 20]).collect();
    let hashes: Vec<[u8; 32]> = (0..24u8).map(|i| [i; 32]).collect();
    let strs: Vec<String> = (0..24).map(|i| format!("k{:02}", i)).collect();
    let k_au: Vec<([u8; 20], u64)> = (0..24u8).map(|i| ([i; 20], i as u64)).collect();
    let k_uu: Vec<(u64, u64)> = (0..24).map(|i| (i, i + 1)).collect();

    macro_rules! mp {
        ($ks:expr, $val:expr) => {
            let v: Vec<_> = $ks.iter().cloned().map(|k| (k, $val)).collect();
            ex_maps_fh::<_, _, foldhash::fast::RandomState>(v.clone());
            ex_maps_fh::<_, _, std::collections::hash_map::RandomState>(v);
        };
    }
    mp!(u32s, ());
    mp!(u32s, 1u32);
    mp!(u32s, [1u64; 2]);
    mp!(u32s, [1u64; 4]);
    mp!(u64s, [1u32; 3]);
    mp!(u64s, [1u64; 5]);
    mp!(u64s, [1u64; 8]);
    mp!(u64s, (Box::new(1u64),));
    mp!(u64s, (String::from("s"), [1u64; 2]));
    mp!(u64s, (String::from("s"), [1u64; 4]));
    mp!(addrs, 1u32);
    mp!(addrs, [1u32; 3]);
    mp!(addrs, [1u64; 5]);
    mp!(addrs, [1u64; 8]);
    mp!(addrs, (Box::new(1u64),));
    mp!(addrs, (String::from("s"), [1u64; 2]));
    mp!(addrs, (String::from("s"), [1u64; 4]));
    mp!(hashes, 1u32);
    mp!(hashes, [1u64; 3]);
    mp!(hashes, [1u64; 6]);
    mp!(strs, [1u64; 3]);
    mp!(strs, [1u64; 6]);
    mp!(strs, [1u64; 8]);
    mp!(strs, (String::from("s"), [1u64; 2]));
    mp!(k_au, ());
    mp!(k_au, [1u64; 2]);
    mp!(k_au, [1u64; 4]);
    mp!(k_uu, ());
    mp!(k_uu, [1u64; 2]);
    mp!(k_uu, [1u64; 4]);

    // 3. SmallVec 1.13.2 common inline capacities
    ex_smallvec::<[u8; 16]>(1u8);
    ex_smallvec::<[u8; 64]>(1u8);
    ex_smallvec::<[u32; 4]>(1u32);
    ex_smallvec::<[u32; 8]>(1u32);
    ex_smallvec::<[u64; 2]>(1u64);
    ex_smallvec::<[u64; 4]>(1u64);
    ex_smallvec::<[u64; 8]>(1u64);
    ex_smallvec::<[[u8; 20]; 4]>([1u8; 20]);
    ex_smallvec::<[[u8; 32]; 4]>([1u8; 32]);
    ex_smallvec::<[String; 4]>(String::from("s"));
}
