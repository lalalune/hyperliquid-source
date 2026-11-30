use std::collections::{BTreeMap, BinaryHeap, VecDeque};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn ex_bt_drop<K: Ord + Clone, V: Clone>(pairs: Vec<(K, V)>, k_mid: K) {
    let mut m: BTreeMap<K, V> = pairs.iter().cloned().collect();
    for (k, v) in &pairs {
        m.entry(k.clone()).or_insert_with(|| v.clone());
    }
    let _ = black_box(m.range(..&k_mid).count());
    let mut r = m.split_off(&k_mid);
    m.append(&mut r);
    m.retain(|k, _| k <= &k_mid);
    let m2 = m.clone();
    let _ = black_box((m.pop_first(), m.pop_last(), m.remove(&k_mid)));
    let _ = black_box(m2.into_iter().rev().count());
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
fn ex_heap<T: Ord>(items: Vec<T>) {
    let mut h = BinaryHeap::from(items);
    let _ = black_box(h.pop());
    black_box(h.into_sorted_vec());
}

fn main() {
    macro_rules! btd {
        ($ks:expr, $mid:expr, $val:expr) => {
            ex_bt_drop($ks.iter().cloned().map(|k| (k, $val)).collect(), $mid);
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

    // 1. Needs-Drop BTreeMap values (8B..152B Drop) on u64, [u8; 20], u32, String, [u8; 32], [u64; 2/3/4]
    btd!(u64s, 12u64, (Box::new(1u64),));
    btd!(u64s, 12u64, (Box::new(1u64), 2u64));
    btd!(u64s, 12u64, (String::from("s"), [1u64; 3]));
    btd!(u64s, 12u64, (String::from("s"), [1u64; 5]));
    btd!(u64s, 12u64, (String::from("s"), [1u64; 6]));
    btd!(u64s, 12u64, (String::from("s"), [1u64; 7]));
    btd!(u64s, 12u64, (String::from("s"), [1u64; 8]));
    btd!(u64s, 12u64, (String::from("s"), [1u64; 10]));
    btd!(u64s, 12u64, (String::from("s"), [1u64; 12]));
    btd!(u64s, 12u64, (String::from("s"), [1u64; 16]));
    btd!(u64s, 12u64, (1u128, String::from("s")));

    btd!(addrs, [12u8; 20], (Box::new(1u64),));
    btd!(addrs, [12u8; 20], (Box::new(1u64), 2u64));
    btd!(addrs, [12u8; 20], (String::from("s"), 1u64));
    btd!(addrs, [12u8; 20], (String::from("s"), [1u64; 3]));
    btd!(addrs, [12u8; 20], (String::from("s"), [1u64; 5]));
    btd!(addrs, [12u8; 20], (String::from("s"), [1u64; 6]));
    btd!(addrs, [12u8; 20], (String::from("s"), [1u64; 8]));
    btd!(addrs, [12u8; 20], (String::from("s"), [1u64; 10]));
    btd!(addrs, [12u8; 20], (String::from("s"), [1u64; 12]));
    btd!(addrs, [12u8; 20], (1u128, String::from("s")));

    btd!(u32s, 12u32, (Box::new(1u64),));
    btd!(u32s, 12u32, (Box::new(1u64), 2u64));
    btd!(u32s, 12u32, (String::from("s"), 1u64));
    btd!(u32s, 12u32, (String::from("s"), [1u64; 2]));
    btd!(u32s, 12u32, (String::from("s"), [1u64; 4]));
    btd!(u32s, 12u32, (String::from("s"), [1u64; 6]));
    btd!(u32s, 12u32, (String::from("s"), [1u64; 8]));

    btd!(strs, String::from("k12"), (Box::new(1u64),));
    btd!(strs, String::from("k12"), (Box::new(1u64), 2u64));
    btd!(strs, String::from("k12"), (String::from("s"), 1u64));
    btd!(strs, String::from("k12"), (String::from("s"), [1u64; 2]));
    btd!(strs, String::from("k12"), (String::from("s"), [1u64; 3]));
    btd!(strs, String::from("k12"), (String::from("s"), [1u64; 4]));
    btd!(strs, String::from("k12"), (String::from("s"), [1u64; 6]));
    btd!(strs, String::from("k12"), (String::from("s"), [1u64; 8]));

    btd!(hashes, [12u8; 32], (Box::new(1u64),));
    btd!(hashes, [12u8; 32], (Box::new(1u64), 2u64));
    btd!(hashes, [12u8; 32], (String::from("s"), 1u64));
    btd!(hashes, [12u8; 32], (String::from("s"), [1u64; 2]));
    btd!(hashes, [12u8; 32], (String::from("s"), [1u64; 4]));
    btd!(k16, [12, 13], (Box::new(1u64),));
    btd!(k16, [12, 13], String::from("s"));
    btd!(k16, [12, 13], (String::from("s"), [1u64; 2]));
    btd!(k16, [12, 13], (String::from("s"), [1u64; 4]));
    btd!(k24, [12, 13, 14], String::from("s"));
    btd!(k24, [12, 13, 14], (String::from("s"), [1u64; 2]));
    btd!(k32, [12, 13, 14, 15], String::from("s"));
    btd!(k32, [12, 13, 14, 15], (String::from("s"), [1u64; 2]));
    btd!(u16s, 12u16, (Box::new(1u64),));
    btd!(u16s, 12u16, (String::from("s"), [1u64; 2]));
    btd!(u8s, 12u8, (Box::new(1u64),));
    btd!(u128s, 12u128, (String::from("s"), [1u64; 2]));

    // 2. Complete VecDeque layout sweep (1B, 2B, 4B, 8B, 16B align, Copy + Drop)
    ex_deque(vec![[1u8; 2]; 16]);
    ex_deque(vec![[1u8; 3]; 16]);
    ex_deque(vec![[1u8; 4]; 16]);
    ex_deque(vec![[1u8; 5]; 16]);
    ex_deque(vec![[1u8; 6]; 16]);
    ex_deque(vec![[1u8; 8]; 16]);
    ex_deque(vec![[1u8; 12]; 16]);
    ex_deque(vec![[1u8; 16]; 16]);
    ex_deque(vec![[1u8; 24]; 16]);
    ex_deque(vec![[1u8; 40]; 16]);
    ex_deque(vec![[1u8; 48]; 16]);
    ex_deque(vec![[1u8; 64]; 16]);
    ex_deque(vec![1u16; 16]);
    ex_deque(vec![[1u16; 3]; 16]);
    ex_deque(vec![[1u16; 5]; 16]);
    ex_deque(vec![[1u32; 2]; 16]);
    ex_deque(vec![[1u32; 3]; 16]);
    ex_deque(vec![[1u32; 5]; 16]);
    ex_deque(vec![[1u32; 6]; 16]);
    ex_deque(vec![[1u32; 7]; 16]);
    ex_deque(vec![[1u32; 9]; 16]);
    ex_deque(vec![[1u32; 10]; 16]);
    ex_deque(vec![[1u32; 12]; 16]);
    ex_deque(vec![[1u32; 16]; 16]);
    ex_deque(vec![[1u64; 9]; 16]);
    ex_deque(vec![[1u64; 11]; 16]);
    ex_deque(vec![[1u64; 13]; 16]);
    ex_deque(vec![[1u64; 14]; 16]);
    ex_deque(vec![[1u64; 15]; 16]);
    ex_deque(vec![[1u64; 18]; 16]);
    ex_deque(vec![[1u64; 20]; 16]);
    ex_deque(vec![[1u64; 24]; 16]);
    ex_deque(vec![[1u64; 32]; 16]);
    ex_deque(vec![[1u128; 2]; 16]);
    ex_deque(vec![[1u128; 3]; 16]);
    ex_deque(vec![[1u128; 4]; 16]);
    ex_deque(vec![(Box::new(1u64),); 16]);
    ex_deque(vec![(Box::new(1u64), 2u64); 16]);
    ex_deque(vec![(String::from("s"), [1u64; 5]); 16]);
    ex_deque(vec![(String::from("s"), [1u64; 7]); 16]);
    ex_deque(vec![(String::from("s"), [1u64; 8]); 16]);
    ex_deque(vec![(String::from("s"), [1u64; 10]); 16]);
    ex_deque(vec![(String::from("s"), [1u64; 12]); 16]);
    ex_deque(vec![(String::from("s"), [1u64; 16]); 16]);
    ex_deque(vec![(1u128, String::from("s")); 16]);

    // 3. BinaryHeap across top HL priority-queue shapes
    ex_heap((0..24u64).collect());
    ex_heap((0..24u32).collect());
    ex_heap((0..24u64).map(|i| (i, i as u32)).collect());
    ex_heap((0..24u8).map(|i| (i as u64, [i; 20])).collect());
    ex_heap((0..24u64).map(|i| (i, format!("s{}", i))).collect());
    ex_heap((0..24u64).map(|i| (i, i + 1, i + 2)).collect());
    ex_heap((0..24u64).map(|i| (i, [i; 2])).collect());
    ex_heap((0..24u64).map(|i| (i, [i; 4])).collect());
}
