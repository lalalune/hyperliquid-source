use std::collections::BTreeMap;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn ex_collect<K: Ord + Clone, V: Clone>(pairs: Vec<(K, V)>, k_mid: K) {
    let mut m: BTreeMap<K, V> = pairs.into_iter().collect();
    let mut r = m.split_off(&k_mid);
    m.append(&mut r);
    black_box(m);
}

fn main() {
    macro_rules! bc {
        ($ks:expr, $mid:expr, $val:expr) => {
            ex_collect($ks.iter().cloned().map(|k| (k, $val)).collect(), $mid);
        };
    }

    let u32s: Vec<u32> = (0..24).rev().collect();
    let u64s: Vec<u64> = (0..24).rev().collect();
    let i64s: Vec<i64> = (0..24).rev().collect();
    let uszs: Vec<usize> = (0..24).rev().collect();
    let u128s: Vec<u128> = (0..24).rev().collect();
    let addrs: Vec<[u8; 20]> = (0..24u8).rev().map(|i| [i; 20]).collect();
    let hashes: Vec<[u8; 32]> = (0..24u8).rev().map(|i| [i; 32]).collect();
    let strs: Vec<String> = (0..24).rev().map(|i| format!("k{:02}", i)).collect();
    let kuu: Vec<(u64, u64)> = (0..24).rev().map(|i| (i, i + 1)).collect();
    let kau: Vec<([u8; 20], u64)> = (0..24u8).rev().map(|i| ([i; 20], i as u64)).collect();
    let kau32: Vec<([u8; 20], u32)> = (0..24u8).rev().map(|i| ([i; 20], i as u32)).collect();

    // 1. 2-byte aligned, odd 4-byte aligned, & extra 8-byte/1-byte sizes on u64
    bc!(u64s, 12u64, 1u16);
    bc!(u64s, 12u64, [1u16; 3]);
    bc!(u64s, 12u64, [1u16; 5]);
    bc!(u64s, 12u64, [1u16; 6]);
    bc!(u64s, 12u64, [1u16; 7]);
    bc!(u64s, 12u64, [1u16; 9]);
    bc!(u64s, 12u64, [1u16; 10]);
    bc!(u64s, 12u64, [1u16; 12]);
    bc!(u64s, 12u64, [1u32; 4]);
    bc!(u64s, 12u64, [1u32; 8]);
    bc!(u64s, 12u64, [1u32; 11]);
    bc!(u64s, 12u64, [1u32; 13]);
    bc!(u64s, 12u64, [1u32; 14]);
    bc!(u64s, 12u64, [1u32; 15]);
    bc!(u64s, 12u64, [1u32; 18]);
    bc!(u64s, 12u64, [1u32; 20]);
    bc!(u64s, 12u64, [1u32; 24]);
    bc!(u64s, 12u64, [1u64; 17]);
    bc!(u64s, 12u64, [1u64; 19]);
    bc!(u64s, 12u64, [1u64; 22]);
    bc!(u64s, 12u64, [1u64; 26]);
    bc!(u64s, 12u64, [1u64; 28]);
    bc!(u64s, 12u64, [1u64; 30]);
    bc!(u64s, 12u64, [1u64; 36]);
    bc!(u64s, 12u64, [1u64; 40]);
    bc!(u64s, 12u64, [1u64; 48]);
    bc!(u64s, 12u64, [1u8; 4]);
    bc!(u64s, 12u64, [1u8; 7]);
    bc!(u64s, 12u64, [1u8; 9]);
    bc!(u64s, 12u64, [1u8; 10]);
    bc!(u64s, 12u64, [1u8; 28]);
    bc!(u64s, 12u64, [1u8; 36]);

    // 2. [u8; 20] (Address) full 1B/2B/4B/8B/16B + Drop sizes
    bc!(addrs, [12u8; 20], 1u16);
    bc!(addrs, [12u8; 20], [1u16; 3]);
    bc!(addrs, [12u8; 20], [1u16; 5]);
    bc!(addrs, [12u8; 20], [1u8; 2]);
    bc!(addrs, [12u8; 20], [1u8; 3]);
    bc!(addrs, [12u8; 20], [1u8; 4]);
    bc!(addrs, [12u8; 20], [1u8; 8]);
    bc!(addrs, [12u8; 20], [1u8; 12]);
    bc!(addrs, [12u8; 20], [1u8; 16]);
    bc!(addrs, [12u8; 20], [1u8; 24]);
    bc!(addrs, [12u8; 20], [1u8; 40]);
    bc!(addrs, [12u8; 20], [1u8; 48]);
    bc!(addrs, [12u8; 20], [1u8; 64]);
    bc!(addrs, [12u8; 20], [1u32; 4]);
    bc!(addrs, [12u8; 20], [1u32; 8]);
    bc!(addrs, [12u8; 20], [1u32; 10]);
    bc!(addrs, [12u8; 20], [1u32; 11]);
    bc!(addrs, [12u8; 20], [1u32; 12]);
    bc!(addrs, [12u8; 20], [1u32; 14]);
    bc!(addrs, [12u8; 20], [1u32; 16]);
    bc!(addrs, [12u8; 20], [1u64; 11]);
    bc!(addrs, [12u8; 20], [1u64; 13]);
    bc!(addrs, [12u8; 20], [1u64; 15]);
    bc!(addrs, [12u8; 20], [1u64; 18]);
    bc!(addrs, [12u8; 20], [1u64; 28]);
    bc!(addrs, [12u8; 20], [1u64; 32]);
    bc!(addrs, [12u8; 20], [1u128; 4]);
    bc!(addrs, [12u8; 20], (String::from("s"), [1u64; 7]));
    bc!(addrs, [12u8; 20], (String::from("s"), [1u64; 9]));
    bc!(addrs, [12u8; 20], (String::from("s"), [1u64; 14]));
    bc!(addrs, [12u8; 20], (String::from("s"), [1u64; 16]));

    // 3. u32, usize, i64, u128, [u8; 32], String missing sizes
    bc!(u32s, 12u32, 1u16);
    bc!(u32s, 12u32, [1u8; 2]);
    bc!(u32s, 12u32, [1u8; 4]);
    bc!(u32s, 12u32, [1u8; 8]);
    bc!(u32s, 12u32, [1u8; 16]);
    bc!(u32s, 12u32, [1u32; 4]);
    bc!(u32s, 12u32, [1u32; 6]);
    bc!(u32s, 12u32, [1u32; 7]);
    bc!(u32s, 12u32, [1u32; 9]);
    bc!(u32s, 12u32, [1u32; 10]);
    bc!(u32s, 12u32, [1u32; 12]);
    bc!(u32s, 12u32, [1u64; 7]);
    bc!(u32s, 12u32, [1u64; 9]);
    bc!(u32s, 12u32, [1u64; 10]);
    bc!(u32s, 12u32, [1u64; 14]);
    bc!(u32s, 12u32, [1u64; 16]);
    bc!(u32s, 12u32, [1u64; 20]);
    bc!(u32s, 12u32, [1u64; 24]);
    bc!(u32s, 12u32, [1u128; 2]);

    bc!(uszs, 12usize, 1u32);
    bc!(uszs, 12usize, 1u128);
    bc!(uszs, 12usize, [1u8; 20]);
    bc!(uszs, 12usize, [1u8; 32]);
    bc!(uszs, 12usize, [1u32; 3]);
    bc!(uszs, 12usize, [1u32; 5]);
    bc!(uszs, 12usize, [1u64; 3]);
    bc!(uszs, 12usize, [1u64; 5]);
    bc!(uszs, 12usize, [1u64; 6]);
    bc!(uszs, 12usize, [1u64; 8]);
    bc!(uszs, 12usize, [1u64; 12]);
    bc!(uszs, 12usize, (String::from("s"), [1u64; 2]));
    bc!(uszs, 12usize, (String::from("s"), [1u64; 4]));

    bc!(i64s, 12i64, 1u32);
    bc!(i64s, 12i64, 1u128);
    bc!(i64s, 12i64, [1u8; 20]);
    bc!(i64s, 12i64, [1u32; 3]);
    bc!(i64s, 12i64, [1u64; 3]);
    bc!(i64s, 12i64, [1u64; 6]);
    bc!(i64s, 12i64, [1u64; 8]);
    bc!(i64s, 12i64, (String::from("s"), [1u64; 2]));

    bc!(u128s, 12u128, 1u32);
    bc!(u128s, 12u128, [1u8; 20]);
    bc!(u128s, 12u128, [1u64; 3]);
    bc!(u128s, 12u128, [1u64; 6]);
    bc!(u128s, 12u128, [1u64; 8]);

    bc!(hashes, [12u8; 32], 1u128);
    bc!(hashes, [12u8; 32], [1u32; 3]);
    bc!(hashes, [12u8; 32], [1u32; 5]);
    bc!(hashes, [12u8; 32], [1u64; 5]);
    bc!(hashes, [12u8; 32], [1u64; 7]);
    bc!(hashes, [12u8; 32], [1u64; 10]);
    bc!(hashes, [12u8; 32], [1u64; 12]);
    bc!(hashes, [12u8; 32], [1u64; 16]);
    bc!(hashes, [12u8; 32], (String::from("s"), [1u64; 6]));

    bc!(strs, String::from("k12"), 1u16);
    bc!(strs, String::from("k12"), [1u8; 4]);
    bc!(strs, String::from("k12"), [1u8; 8]);
    bc!(strs, String::from("k12"), [1u8; 16]);
    bc!(strs, String::from("k12"), [1u32; 4]);
    bc!(strs, String::from("k12"), [1u32; 5]);
    bc!(strs, String::from("k12"), [1u32; 6]);
    bc!(strs, String::from("k12"), [1u32; 7]);
    bc!(strs, String::from("k12"), [1u32; 9]);
    bc!(strs, String::from("k12"), [1u64; 5]);
    bc!(strs, String::from("k12"), [1u64; 7]);
    bc!(strs, String::from("k12"), [1u64; 9]);
    bc!(strs, String::from("k12"), [1u64; 10]);
    bc!(strs, String::from("k12"), [1u64; 16]);
    bc!(strs, String::from("k12"), [1u64; 20]);
    bc!(strs, String::from("k12"), [1u128; 2]);
    bc!(strs, String::from("k12"), (String::from("s"), [1u64; 5]));
    bc!(strs, String::from("k12"), (String::from("s"), [1u64; 10]));
    bc!(strs, String::from("k12"), (String::from("s"), [1u64; 12]));

    // 4. Composite keys (u64, u64), ([u8; 20], u64), ([u8; 20], u32)
    bc!(kuu, (12, 13), [1u64; 5]);
    bc!(kuu, (12, 13), [1u64; 7]);
    bc!(kuu, (12, 13), [1u64; 10]);
    bc!(kuu, (12, 13), [1u64; 12]);
    bc!(kuu, (12, 13), (String::from("s"), [1u64; 3]));
    bc!(kau, ([12u8; 20], 12), [1u64; 2]);
    bc!(kau, ([12u8; 20], 12), [1u64; 3]);
    bc!(kau, ([12u8; 20], 12), [1u64; 6]);
    bc!(kau, ([12u8; 20], 12), [1u64; 8]);
    bc!(kau, ([12u8; 20], 12), String::from("s"));
    bc!(kau, ([12u8; 20], 12), (String::from("s"), [1u64; 2]));
    bc!(kau32, ([12u8; 20], 12), [1u64; 3]);
    bc!(kau32, ([12u8; 20], 12), [1u64; 6]);
    bc!(kau32, ([12u8; 20], 12), String::from("s"));
}
