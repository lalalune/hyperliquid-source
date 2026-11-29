use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn ex_bt<K: Ord + Clone, V: Clone>(pairs: Vec<(K, V)>, k_mid: K) {
    let mut m: BTreeMap<K, V> = pairs.iter().cloned().collect();
    for (k, v) in &pairs {
        m.entry(k.clone()).and_modify(|e| *e = v.clone()).or_insert_with(|| v.clone());
    }
    let _ = black_box((m.range(..&k_mid).count(), m.iter().rev().count()));
    let mut r = m.split_off(&k_mid);
    m.append(&mut r);
    m.retain(|k, _| k <= &k_mid);
    let mut m2 = m.clone();
    let _ = black_box((m.pop_first(), m.pop_last(), m.remove(&k_mid)));
    let _ = black_box(m.into_iter().rev().count());
    m2.clear();
    black_box(m2);
}

#[inline(never)]
fn ex_bset<K: Ord + Clone>(ks: Vec<K>, k_mid: K) {
    let mut s: BTreeSet<K> = ks.into_iter().collect();
    let mut r = s.split_off(&k_mid);
    s.append(&mut r);
    s.retain(|k| k <= &k_mid);
    let s2 = s.clone();
    let _ = black_box((s.pop_first(), s.pop_last(), s.remove(&k_mid), s2.into_iter().rev().count()));
}

fn main() {
    macro_rules! bt {
        ($ks:expr, $mid:expr, $val:expr) => {
            ex_bt($ks.iter().cloned().map(|k| (k, $val)).collect(), $mid);
        };
    }

    let u8s: Vec<u8> = (0..24).collect();
    let u16s: Vec<u16> = (0..24).collect();
    let u32s: Vec<u32> = (0..24).collect();
    let u64s: Vec<u64> = (0..24).collect();
    let u128s: Vec<u128> = (0..24).collect();
    let addrs: Vec<[u8; 20]> = (0..24u8).map(|i| [i; 20]).collect();
    let hashes: Vec<[u8; 32]> = (0..24u8).map(|i| [i; 32]).collect();
    let k16: Vec<[u64; 2]> = (0..24).map(|i| [i, i + 1]).collect();
    let k24: Vec<[u64; 3]> = (0..24).map(|i| [i, i + 1, i + 2]).collect();
    let k32: Vec<[u64; 4]> = (0..24).map(|i| [i, i + 1, i + 2, i + 3]).collect();
    let strs: Vec<String> = (0..24).map(|i| format!("k{:02}", i)).collect();

    // 1. 4-byte aligned, 1-byte aligned, 16-byte aligned, and large 8-byte aligned Copy values on u64
    bt!(u64s, 12u64, [1u8; 2]);
    bt!(u64s, 12u64, [1u8; 3]);
    bt!(u64s, 12u64, [1u8; 5]);
    bt!(u64s, 12u64, [1u8; 6]);
    bt!(u64s, 12u64, [1u8; 8]);
    bt!(u64s, 12u64, [1u8; 12]);
    bt!(u64s, 12u64, [1u8; 16]);
    bt!(u64s, 12u64, [1u8; 24]);
    bt!(u64s, 12u64, [1u8; 40]);
    bt!(u64s, 12u64, [1u8; 48]);
    bt!(u64s, 12u64, [1u8; 64]);
    bt!(u64s, 12u64, [1u32; 3]);
    bt!(u64s, 12u64, [1u32; 5]);
    bt!(u64s, 12u64, [1u32; 6]);
    bt!(u64s, 12u64, [1u32; 7]);
    bt!(u64s, 12u64, [1u32; 9]);
    bt!(u64s, 12u64, [1u32; 10]);
    bt!(u64s, 12u64, [1u32; 12]);
    bt!(u64s, 12u64, [1u32; 16]);
    bt!(u64s, 12u64, [1u64; 9]);
    bt!(u64s, 12u64, [1u64; 11]);
    bt!(u64s, 12u64, [1u64; 13]);
    bt!(u64s, 12u64, [1u64; 14]);
    bt!(u64s, 12u64, [1u64; 15]);
    bt!(u64s, 12u64, [1u64; 18]);
    bt!(u64s, 12u64, [1u64; 20]);
    bt!(u64s, 12u64, [1u64; 24]);
    bt!(u64s, 12u64, [1u64; 32]);
    bt!(u64s, 12u64, [1u128; 2]);
    bt!(u64s, 12u64, [1u128; 3]);
    bt!(u64s, 12u64, [1u128; 4]);

    // 2. [u8; 20] (Address) with missing Copy sizes/alignments
    bt!(addrs, [12u8; 20], true);
    bt!(addrs, [12u8; 20], 1u32);
    bt!(addrs, [12u8; 20], [1u8; 20]);
    bt!(addrs, [12u8; 20], [1u32; 3]);
    bt!(addrs, [12u8; 20], [1u32; 5]);
    bt!(addrs, [12u8; 20], [1u32; 6]);
    bt!(addrs, [12u8; 20], [1u32; 7]);
    bt!(addrs, [12u8; 20], [1u32; 9]);
    bt!(addrs, [12u8; 20], [1u64; 7]);
    bt!(addrs, [12u8; 20], [1u64; 9]);
    bt!(addrs, [12u8; 20], [1u64; 10]);
    bt!(addrs, [12u8; 20], [1u64; 14]);
    bt!(addrs, [12u8; 20], [1u64; 16]);
    bt!(addrs, [12u8; 20], [1u64; 20]);
    bt!(addrs, [12u8; 20], [1u64; 24]);
    bt!(addrs, [12u8; 20], [1u128; 2]);
    bt!(addrs, [12u8; 20], [1u128; 3]);

    // 3. u32, u16, u8, u128, [u8; 32], [u64; 2/3/4], String with Copy grids
    bt!(u32s, 12u32, true);
    bt!(u32s, 12u32, 1u32);
    bt!(u32s, 12u32, 1u128);
    bt!(u32s, 12u32, [1u8; 20]);
    bt!(u32s, 12u32, [1u8; 32]);
    bt!(u32s, 12u32, [1u32; 3]);
    bt!(u32s, 12u32, [1u32; 5]);
    bt!(u32s, 12u32, [1u64; 3]);
    bt!(u32s, 12u32, [1u64; 5]);
    bt!(u32s, 12u32, [1u64; 6]);
    bt!(u32s, 12u32, [1u64; 8]);
    bt!(u32s, 12u32, [1u64; 12]);
    bt!(u16s, 12u16, 1u32);
    bt!(u16s, 12u16, [1u8; 20]);
    bt!(u16s, 12u16, [1u64; 3]);
    bt!(u16s, 12u16, [1u64; 6]);
    bt!(u16s, 12u16, [1u64; 8]);
    bt!(u8s, 12u8, 1u32);
    bt!(u8s, 12u8, [1u64; 2]);
    bt!(u8s, 12u8, [1u64; 4]);
    bt!(u128s, 12u128, [1u64; 4]);
    bt!(u128s, 12u128, [1u128; 2]);
    bt!(hashes, [12u8; 32], true);
    bt!(hashes, [12u8; 32], 1u32);
    bt!(hashes, [12u8; 32], [1u8; 20]);
    bt!(hashes, [12u8; 32], [1u8; 32]);
    bt!(hashes, [12u8; 32], [1u64; 3]);
    bt!(hashes, [12u8; 32], [1u64; 6]);
    bt!(hashes, [12u8; 32], [1u64; 8]);
    bt!(k16, [12, 13], 1u32);
    bt!(k16, [12, 13], [1u64; 2]);
    bt!(k16, [12, 13], [1u64; 4]);
    bt!(k16, [12, 13], [1u64; 6]);
    bt!(k16, [12, 13], [1u64; 8]);
    bt!(k24, [12, 13, 14], ());
    bt!(k24, [12, 13, 14], 1u64);
    bt!(k24, [12, 13, 14], [1u64; 2]);
    bt!(k24, [12, 13, 14], [1u64; 4]);
    bt!(k32, [12, 13, 14, 15], ());
    bt!(k32, [12, 13, 14, 15], 1u64);
    bt!(k32, [12, 13, 14, 15], [1u64; 2]);
    bt!(k32, [12, 13, 14, 15], [1u64; 4]);
    bt!(strs, String::from("k12"), true);
    bt!(strs, String::from("k12"), 1u32);
    bt!(strs, String::from("k12"), 1u128);
    bt!(strs, String::from("k12"), [1u8; 20]);
    bt!(strs, String::from("k12"), [1u8; 32]);
    bt!(strs, String::from("k12"), [1u32; 3]);
    bt!(strs, String::from("k12"), [1u64; 3]);
    bt!(strs, String::from("k12"), [1u64; 6]);
    bt!(strs, String::from("k12"), [1u64; 8]);
    bt!(strs, String::from("k12"), [1u64; 12]);

    // 4. Reverse (orderbook bids!), Option, Vec<u8>, and multi-field composite keys
    let ru64: Vec<Reverse<u64>> = (0..24).map(Reverse).collect();
    let ri64: Vec<Reverse<i64>> = (0..24).map(Reverse).collect();
    let ru32: Vec<Reverse<u32>> = (0..24).map(Reverse).collect();
    let ru128: Vec<Reverse<u128>> = (0..24).map(Reverse).collect();
    bt!(ru64, Reverse(12), ());
    bt!(ru64, Reverse(12), 1u64);
    bt!(ru64, Reverse(12), [1u64; 2]);
    bt!(ru64, Reverse(12), [1u64; 4]);
    bt!(ru64, Reverse(12), vec![1u64; 4]);
    bt!(ri64, Reverse(12), 1u64);
    bt!(ru32, Reverse(12), 1u64);
    bt!(ru128, Reverse(12), 1u64);

    let ou64: Vec<Option<u64>> = (0..24).map(Some).collect();
    let oa: Vec<Option<[u8; 20]>> = (0..24u8).map(|i| Some([i; 20])).collect();
    let ostr: Vec<Option<String>> = (0..24).map(|i| Some(format!("s{}", i))).collect();
    let vb: Vec<Vec<u8>> = (0..24u8).map(|i| vec![i; 12]).collect();
    bt!(ou64, Some(12), 1u64);
    bt!(oa, Some([12u8; 20]), 1u64);
    bt!(ostr, Some(String::from("s12")), 1u64);
    bt!(vb, vec![12u8; 12], ());
    bt!(vb, vec![12u8; 12], 1u64);
    bt!(vb, vec![12u8; 12], vec![1u8; 8]);

    let k_u3: Vec<(u64, u64, u64)> = (0..24).map(|i| (i, i + 1, i + 2)).collect();
    let k_auu: Vec<([u8; 20], u64, u64)> = (0..24u8).map(|i| ([i; 20], i as u64, i as u64 + 1)).collect();
    let k_ab: Vec<([u8; 20], bool)> = (0..24u8).map(|i| ([i; 20], i % 2 == 0)).collect();
    let k_au8: Vec<([u8; 20], u8)> = (0..24u8).map(|i| ([i; 20], i)).collect();
    let k_bu64: Vec<(bool, u64)> = (0..24).map(|i| (i % 2 == 0, i)).collect();
    let k_u8a: Vec<(u8, [u8; 20])> = (0..24u8).map(|i| (i, [i; 20])).collect();
    let k_u32a: Vec<(u32, [u8; 20])> = (0..24u8).map(|i| (i as u32, [i; 20])).collect();
    let k_su32: Vec<(String, u32)> = (0..24).map(|i| (format!("s{}", i), i)).collect();
    let k_sa: Vec<(String, [u8; 20])> = (0..24u8).map(|i| (format!("s{}", i), [i; 20])).collect();
    bt!(k_u3, (12, 13, 14), 1u64);
    bt!(k_auu, ([12u8; 20], 12, 13), 1u64);
    bt!(k_ab, ([12u8; 20], true), 1u64);
    bt!(k_au8, ([12u8; 20], 12), 1u64);
    bt!(k_bu64, (true, 12), 1u64);
    bt!(k_u8a, (12, [12u8; 20]), 1u64);
    bt!(k_u32a, (12, [12u8; 20]), 1u64);
    bt!(k_su32, (String::from("s12"), 12), 1u64);
    bt!(k_sa, (String::from("s12"), [12u8; 20]), 1u64);

    ex_bset(k_u3, (12, 13, 14));
    ex_bset(k_auu, ([12u8; 20], 12, 13));
    ex_bset(k_u32a, (12, [12u8; 20]));
    ex_bset(k_sa, (String::from("s12"), [12u8; 20]));
    ex_bset(vb, vec![12u8; 12]);
}
