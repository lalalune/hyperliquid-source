use node115_oracle_nested_keys::{Map, dispatch::State, native_filter::Value};
use std::collections::BinaryHeap;
fn value(x: u8, i: u8) -> Value {
    let mut bytes: [u8; 88] = std::array::from_fn(|j| x + i + j as u8);
    bytes[8] = (x + i) % 2;
    let mut words = bytes
        .chunks_exact(8)
        .map(|w| u64::from_le_bytes(w.try_into().unwrap()));
    Value {
        prefix: [words.next().unwrap(), words.next().unwrap()],
        selection: words.next().unwrap(),
        suffix: std::array::from_fn(|_| words.next().unwrap()),
    }
}
fn hex(v: &Value) -> String {
    v.prefix
        .iter()
        .chain([&v.selection])
        .chain(&v.suffix)
        .flat_map(|w| w.to_le_bytes())
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn main() {
    for n in [0, 1, 2, 5, 9] {
        for head in 0..=n {
            for x in 0..=4 {
                for key in 0..=n + 1 {
                    let mut state = State {
                        pending: BinaryHeap::new(),
                        live: Map::Ring(Default::default()),
                        filtered: Map::Ring(
                            (1..=3)
                                .map(|a| {
                                    let mut ring = std::collections::VecDeque::with_capacity(n + 1);
                                    for _ in 0..head {
                                        ring.push_back((0, value(a, 0)));
                                        ring.pop_front();
                                    }
                                    ring.extend((0..n).map(|i| (i as u64 + 1, value(a, i as u8))));
                                    ([a; 20], Map::Ring(ring))
                                })
                                .collect(),
                        ),
                    };
                    let v = state.take_filtered(&[x; 20], key as u64);
                    print!(
                        "{n} {head} {x} {key} {}",
                        v.as_ref().map(hex).unwrap_or("-".into())
                    );
                    let Map::Ring(groups) = state.filtered else {
                        panic!()
                    };
                    for (a, child) in groups {
                        print!(" |{}", a[0]);
                        let Map::Ring(rows) = child else { panic!() };
                        for (k, v) in rows {
                            print!(" {k}:{}", hex(&v));
                        }
                    }
                    println!();
                }
            }
        }
    }
}
