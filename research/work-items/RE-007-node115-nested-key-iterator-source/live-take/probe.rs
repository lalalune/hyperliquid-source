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
fn run(n: u8, head: usize, f: u8, x: u8, k: u64) {
    let mut state = State {
        pending: BinaryHeap::new(),
        live: groups(n, head, |a, b| {
            let mut bytes: [u8; 104] = std::array::from_fn(|j| a + b + j as u8);
            bytes[34] = b % 2;
            std::array::from_fn(|j| u64::from_le_bytes(bytes[j * 8..j * 8 + 8].try_into().unwrap()))
        }),
        filtered: groups(f, f as usize, |a, b| {
            let mut bytes: [u8; 88] = std::array::from_fn(|j| a + b - 1 + j as u8);
            bytes[8] = (a + b - 1) % 2;
            let word = |j: usize| u64::from_le_bytes(bytes[j * 8..j * 8 + 8].try_into().unwrap());
            Value {
                prefix: [word(0), word(1)],
                selection: word(2),
                suffix: std::array::from_fn(|i| word(i + 3)),
            }
        }),
    };
    print!("{n} {head} {f} {x} {k} ");
    match state.take(&[x; 20], k) {
        None => print!("d4"),
        Some(Taken::Filtered(v)) => print!("0.{}", filtered(&v)),
        Some(Taken::Live(v)) => print!("1.{}", hex(&v)),
    }
    show(state.filtered, filtered);
    show(state.live, |v| hex(v));
    println!();
}
fn main() {
    for n in [0, 1, 2, 5, 9] {
        for head in [0, n as usize / 2, n as usize]
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>()
        {
            for f in [0, 1, 3] {
                for x in 0..=4 {
                    for k in (0..=n as u64 + 1).chain([u64::MAX]) {
                        run(n, head, f, x, k);
                    }
                }
            }
        }
    }
}
