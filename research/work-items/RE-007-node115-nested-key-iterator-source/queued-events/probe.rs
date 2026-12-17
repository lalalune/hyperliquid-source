use node115_oracle_nested_keys::{
    Map, Outer,
    dispatch::{State, Taken},
    native_filter::Value,
};
use std::collections::{BinaryHeap, VecDeque};
fn hex(words: &[u64]) -> String {
    words
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn filtered(v: &Value) -> String {
    hex(&v.prefix) + &hex(&[v.selection]) + &hex(&v.suffix)
}
fn groups<V>(n: u8, head: usize, make: impl Fn(u8, u8) -> V) -> Outer<V> {
    Map::Ring(
        (1..=3)
            .map(|x| {
                let mut ring = VecDeque::with_capacity(n as usize + 1);
                for _ in 0..head {
                    ring.push_back((0, make(x, 1)));
                    ring.pop_front();
                }
                for k in 1..=n {
                    ring.push_back((k as u64, make(x, k)));
                }
                ([x; 20], Map::Ring(ring))
            })
            .collect(),
    )
}
fn show<V>(groups: Outer<V>, encode: impl Fn(&V) -> String) {
    print!(" /");
    let Map::Ring(groups) = groups else { panic!() };
    for (a, rows) in groups {
        print!(" {}", a[0]);
        let Map::Ring(rows) = rows else { panic!() };
        for (k, v) in rows {
            print!(":{k}.{}", encode(&v));
        }
    }
}
use node115_oracle_nested_keys::dispatch::{Pending, dispatch};
use std::cmp::Reverse;
fn bytes(b: &[u8]) -> String {
    b.iter().map(|v| format!("{v:02x}")).collect()
}
fn run(index: u8, n: u8, wanted: u64, mode: u8, repeats: usize) {
    let mut state = State {
        pending: BinaryHeap::new(),
        live: groups(n, n.into(), |a, b| {
            let mut raw: [u8; 104] = std::array::from_fn(|j| a + b + j as u8);
            raw[34] = b % 2;
            let selection = wanted + u64::from(mode & 2 != 0 && (a + b) % 2 == 1);
            raw[..8].copy_from_slice(&selection.to_le_bytes());
            std::array::from_fn(|j| u64::from_le_bytes(raw[j * 8..j * 8 + 8].try_into().unwrap()))
        }),
        filtered: groups(1, 1, |a, _| {
            let mut raw: [u8; 88] = std::array::from_fn(|j| a + j as u8);
            raw[8] = a % 2;
            let word = |j: usize| u64::from_le_bytes(raw[j * 8..j * 8 + 8].try_into().unwrap());
            Value {
                prefix: [word(0), word(1)],
                selection: if mode & 1 == 0 { wanted } else { 39999 },
                suffix: std::array::from_fn(|i| word(i + 3)),
            }
        }),
    };
    let mut items = vec![(4, 1), (1, 0)];
    for x in 1..=3 {
        for k in 1..=n {
            items.extend(std::iter::repeat_n((x, k), repeats));
        }
    }
    for (i, (x, k)) in items.into_iter().enumerate() {
        state.pending.push(Reverse(Pending {
            address: [x; 20],
            key: k.into(),
            stamp: (
                [-2, 1, 3][i % 3].try_into().unwrap(),
                (i % 2) as u32,
                i as u32,
            ),
        }));
    }
    print!("{index} {n} {wanted} {mode} {repeats}");
    dispatch(&mut state, wanted, 0, 0, |s, a, k, reason, _, _| {
        let (tag, selection, body, last) = match s.take(a, k).unwrap() {
            Taken::Filtered(v) => (0, v.selection, filtered(&v), v.suffix[7] >> 56),
            Taken::Live(v) => (1, v[0], hex(&v), v[12] >> 56),
        };
        let market = if index % 2 == 0 {
            (selection / 10000) as i64
        } else {
            -1
        };
        let mut front = 4u64.to_le_bytes().to_vec();
        front.extend((0..120).map(|j| last as u8 + tag + j));
        front.extend(reason.to_le_bytes());
        let mut back = k.to_le_bytes().to_vec();
        back.extend(0..12);
        back.extend(a);
        print!(" {tag}:{market}:{body}/{}/{}", bytes(&front), bytes(&back));
    });
    show(state.filtered, filtered);
    show(state.live, |v| hex(v));
    for Reverse(p) in state.pending.as_slice() {
        let mut raw = p.key.to_le_bytes().to_vec();
        raw.extend(p.stamp.0.get().to_le_bytes());
        raw.extend(p.stamp.1.to_le_bytes());
        raw.extend(p.stamp.2.to_le_bytes());
        raw.extend(p.address);
        print!(" {}", bytes(&raw));
    }
    println!();
}
fn main() {
    for index in 0..4 {
        for n in [1, 3, 5] {
            for wanted in [9999, 10000] {
                for mode in 0..4 {
                    for repeats in 1..=3 {
                        run(index, n, wanted, mode, repeats);
                    }
                }
            }
        }
    }
}
