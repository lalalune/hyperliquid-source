use std::cmp::Reverse;
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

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

fn main() {
    // 1. Reverse<T> orderbook/leaderboard descending sorts
    ex_sort((0..32u8).map(Reverse).collect());
    ex_sort((0..32u16).map(Reverse).collect());
    ex_sort((0..32u32).map(Reverse).collect());
    ex_sort((0..32u64).map(Reverse).collect());
    ex_sort((0..32i32).map(Reverse).collect());
    ex_sort((0..32i64).map(Reverse).collect());
    ex_sort((0..32usize).map(Reverse).collect());
    ex_sort((0..32u128).map(Reverse).collect());
    ex_sort((0..32u8).map(|i| Reverse([i; 20])).collect());
    ex_sort((0..32u8).map(|i| Reverse([i; 32])).collect());
    ex_sort((0..32u32).map(|i| Reverse(format!("k{:03}", i))).collect());
    ex_sort((0..32u64).map(|i| Reverse((i, i + 1))).collect());
    ex_sort((0..32u64).map(|i| Reverse((i, i as u32))).collect());
    ex_sort((0..32i64).map(|i| Reverse((i, i as u64))).collect());
    ex_sort((0..32u8).map(|i| Reverse(([i; 20], i as u64))).collect());
    ex_sort((0..32u64).map(|i| Reverse((format!("k{}", i), i))).collect());
    ex_sort((0..32u64).map(|i| Reverse((i as u128, i))).collect());

    // 2. (Reverse<K>, V) mixed ascending/descending composite sorts
    ex_sort((0..32u64).map(|i| (Reverse(i), i * 3)).collect());
    ex_sort((0..32u64).map(|i| (Reverse(i), i as u32)).collect());
    ex_sort((0..32u64).map(|i| (Reverse(i), i as usize)).collect());
    ex_sort((0..32u8).map(|i| (Reverse(i as u64), [i; 20])).collect());
    ex_sort((0..32u8).map(|i| (Reverse(i as u64), [i; 32])).collect());
    ex_sort((0..32u64).map(|i| (Reverse(i), format!("v{}", i))).collect());
    ex_sort((0..32u64).map(|i| (Reverse(i), [i; 2])).collect());
    ex_sort((0..32u64).map(|i| (Reverse(i), [i; 3])).collect());
    ex_sort((0..32u64).map(|i| (Reverse(i), [i; 4])).collect());
    ex_sort((0..32i64).map(|i| (Reverse(i), i as u64)).collect());
    ex_sort((0..32u8).map(|i| (Reverse(i as i64), [i; 20])).collect());
    ex_sort((0..32u64).map(|i| (Reverse(i as u128), i)).collect());
    ex_sort((0..32u8).map(|i| (Reverse(i as u128), [i; 20])).collect());
    ex_sort((0..32u32).map(|i| (Reverse(i), i as u64)).collect());
    ex_sort((0..32usize).map(|i| (Reverse(i), i)).collect());

    // 3. (K, Payload) wider Copy + Drop shapes (24..136 B)
    ex_sort((0..32u64).rev().map(|i| (i, [i; 2])).collect());
    ex_sort((0..32u64).rev().map(|i| (i, [i; 3])).collect());
    ex_sort((0..32u64).rev().map(|i| (i, [i; 4])).collect());
    ex_sort((0..32u64).rev().map(|i| (i, [i; 5])).collect());
    ex_sort((0..32u64).rev().map(|i| (i, [i; 6])).collect());
    ex_sort((0..32u64).rev().map(|i| (i, [i; 7])).collect());
    ex_sort((0..32u64).rev().map(|i| (i, [i; 8])).collect());
    ex_sort((0..32u64).rev().map(|i| (i, [i; 10])).collect());
    ex_sort((0..32u64).rev().map(|i| (i, [i; 12])).collect());
    ex_sort((0..32u64).rev().map(|i| (i, [i; 16])).collect());
    ex_sort((0..32u32).rev().map(|i| (i, [i; 2])).collect());
    ex_sort((0..32u32).rev().map(|i| (i, [i; 3])).collect());
    ex_sort((0..32u32).rev().map(|i| (i, [i; 4])).collect());
    ex_sort((0..32u32).rev().map(|i| (i, [i; 5])).collect());
    ex_sort((0..32u32).rev().map(|i| (i, [i; 6])).collect());
    ex_sort((0..32u32).rev().map(|i| (i, [i; 8])).collect());
    ex_sort((0..32u32).rev().map(|i| (i, [i as u64; 2])).collect());
    ex_sort((0..32u32).rev().map(|i| (i, [i as u64; 3])).collect());
    ex_sort((0..32u32).rev().map(|i| (i, [i as u64; 4])).collect());
    ex_sort((0..32i64).rev().map(|i| (i, [i as u64; 2])).collect());
    ex_sort((0..32i64).rev().map(|i| (i, [i as u64; 3])).collect());
    ex_sort((0..32i64).rev().map(|i| (i, [i as u64; 4])).collect());
    ex_sort((0..32usize).rev().map(|i| (i, [i as u64; 2])).collect());
    ex_sort((0..32usize).rev().map(|i| (i, [i as u64; 4])).collect());
    ex_sort((0..32u8).rev().map(|i| ([i; 20], [i as u64; 2])).collect());
    ex_sort((0..32u8).rev().map(|i| ([i; 20], [i as u64; 3])).collect());
    ex_sort((0..32u8).rev().map(|i| ([i; 20], [i as u64; 4])).collect());
    ex_sort((0..32u8).rev().map(|i| ([i; 20], [i as u64; 6])).collect());
    ex_sort((0..32u8).rev().map(|i| ([i; 20], [i as u64; 8])).collect());
    ex_sort((0..32u8).rev().map(|i| ([i; 20], [i; 32])).collect());
    ex_sort((0..32u8).rev().map(|i| ([i; 32], [i; 20])).collect());
    ex_sort((0..32u8).rev().map(|i| ([i; 32], [i as u64; 2])).collect());
    ex_sort((0..32u8).rev().map(|i| ([i; 32], [i as u64; 4])).collect());
    ex_sort((0..32u8).rev().map(|i| ([i; 32], [i; 32])).collect());
    ex_sort((0..32u64).rev().map(|i| (format!("k{}", i), [i; 2])).collect());
    ex_sort((0..32u64).rev().map(|i| (format!("k{}", i), [i; 3])).collect());
    ex_sort((0..32u64).rev().map(|i| (format!("k{}", i), [i; 4])).collect());
    ex_sort((0..32u64).rev().map(|i| (format!("k{}", i), [i; 6])).collect());
    ex_sort((0..32u64).rev().map(|i| (format!("k{}", i), vec![i as u8; 4])).collect());
    ex_sort((0..32u64).rev().map(|i| (i, format!("k{}", i), i + 1)).collect());
    ex_sort((0..32u64).rev().map(|i| (i, i + 1, format!("k{}", i))).collect());
    ex_sort((0..32u64).rev().map(|i| (i, Some(i + 1))).collect());
    ex_sort((0..32u64).rev().map(|i| (i, Some(format!("s{}", i)))).collect());
    ex_sort((0..32u8).rev().map(|i| ([i; 20], i as u64, i as u64 + 1)).collect());
    ex_sort((0..32u8).rev().map(|i| ([i; 20], i as u32, i as u64)).collect());
    ex_sort((0..32u8).rev().map(|i| (i as u32, [i; 20])).collect());
    ex_sort((0..32u8).rev().map(|i| (i as u16, [i; 20])).collect());
    ex_sort((0..32u8).rev().map(|i| (i, [i; 20])).collect());
    ex_sort((0..32u8).rev().map(|i| (i, [i; 32])).collect());
    ex_sort((0..32u8).rev().map(|i| (i as u16, [i; 32])).collect());
    ex_sort((0..32u8).rev().map(|i| (i as u32, [i; 32])).collect());

    // 4. Small scalar pair combos & bool/Option/std types
    ex_sort((0..32u16).rev().map(|i| (i, i as u32)).collect());
    ex_sort((0..32u32).rev().map(|i| (i, i as u16)).collect());
    ex_sort((0..32u8).rev().map(|i| (i, i as u32)).collect());
    ex_sort((0..32u32).rev().map(|i| (i, i as u8)).collect());
    ex_sort((0..32u8).rev().map(|i| (i, i as u16)).collect());
    ex_sort((0..32u16).rev().map(|i| (i, i as u8)).collect());
    ex_sort((0..32u8).rev().map(|i| (i, format!("s{}", i))).collect());
    ex_sort((0..32u16).rev().map(|i| (i, format!("s{}", i))).collect());
    ex_sort((0..32i32).rev().map(|i| (i, i as u64)).collect());
    ex_sort((0..32i32).rev().map(|i| (i, i + 1)).collect());
    ex_sort((0..32i32).rev().map(|i| (i, format!("s{}", i))).collect());
    ex_sort((0..32i64).rev().map(|i| (i, format!("s{}", i))).collect());
    ex_sort((0..32u128).rev().map(|i| (i, i + 1)).collect());
    ex_sort((0..32u128).rev().map(|i| (i, format!("s{}", i))).collect());
    ex_sort((0..32u8).rev().map(|i| (i as u128, [i; 20])).collect());
    ex_sort((0..32usize).rev().map(|i| (i, format!("s{}", i))).collect());
    ex_sort((0..32usize).rev().map(|i| (format!("s{}", i), i)).collect());
    ex_sort((0..32u64).rev().map(|i| (i % 2 == 0, format!("s{}", i))).collect());
    ex_sort((0..32u64).rev().map(|i| (i % 2 == 0, i)).collect());
    ex_sort((0..32u32).rev().map(|i| (i % 2 == 0, i)).collect());
    ex_sort((0..32u8).rev().map(|i| (i % 2 == 0, [i; 20])).collect());
    ex_sort((0..32u64).rev().map(Some).collect());
    ex_sort((0..32u32).rev().map(Some).collect());
    ex_sort((0..32i64).rev().map(Some).collect());
    ex_sort((0..32u128).rev().map(Some).collect());
    ex_sort((0..32u8).rev().map(|i| Some([i; 20])).collect());
    ex_sort((0..32u8).rev().map(|i| Some([i; 32])).collect());
    ex_sort((0..32u64).rev().map(|i| Some(format!("s{}", i))).collect());

    // 5. Fixed arrays, Vec/Box, std net/time/path, f64/f32 total_cmp
    ex_sort((0..32u64).rev().map(|i| [i; 2]).collect());
    ex_sort((0..32u64).rev().map(|i| [i; 3]).collect());
    ex_sort((0..32u64).rev().map(|i| [i; 4]).collect());
    ex_sort((0..32u64).rev().map(|i| [i; 6]).collect());
    ex_sort((0..32u64).rev().map(|i| [i; 8]).collect());
    ex_sort((0..32u32).rev().map(|i| [i; 3]).collect());
    ex_sort((0..32u32).rev().map(|i| [i; 4]).collect());
    ex_sort((0..32u32).rev().map(|i| [i; 6]).collect());
    ex_sort((0..32u8).rev().map(|i| [i; 4]).collect());
    ex_sort((0..32u8).rev().map(|i| [i; 8]).collect());
    ex_sort((0..32u8).rev().map(|i| [i; 12]).collect());
    ex_sort((0..32u8).rev().map(|i| [i; 16]).collect());
    ex_sort((0..32u8).rev().map(|i| [i; 24]).collect());
    ex_sort((0..32u8).rev().map(|i| [i; 64]).collect());
    ex_sort((0..32u128).rev().map(|i| [i; 2]).collect());
    ex_sort((0..32u8).rev().map(|i| vec![i; 8]).collect());
    ex_sort((0..32u64).rev().map(|i| vec![i; 4]).collect());
    ex_sort((0..32u64).rev().map(|i| format!("b{}", i).into_boxed_str()).collect());
    ex_sort((0..32u8).rev().map(|i| vec![i; 8].into_boxed_slice()).collect());
    ex_sort((0..32u64).rev().map(Duration::from_millis).collect());
    ex_sort((0..32u64).rev().map(|i| SystemTime::UNIX_EPOCH + Duration::from_secs(i)).collect());
    ex_sort((0..32u8).rev().map(|i| IpAddr::V4(Ipv4Addr::new(10, 0, 0, i))).collect());
    ex_sort((0..32u16).rev().map(|i| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), i)).collect());
    ex_sort((0..32u32).rev().map(|i| PathBuf::from(format!("/tmp/p{}", i))).collect());

    let mut vf64: Vec<f64> = (0..32).rev().map(|i| i as f64 * 0.5).collect();
    vf64.sort_by(f64::total_cmp);
    vf64.sort_unstable_by(f64::total_cmp);
    let mut vf32: Vec<f32> = (0..32).rev().map(|i| i as f32 * 0.5).collect();
    vf32.sort_by(f32::total_cmp);
    vf32.sort_unstable_by(f32::total_cmp);
    black_box((vf64, vf32));
}
