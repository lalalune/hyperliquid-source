use node115_oracle_nested_keys::{
    Map,
    dispatch::{State, dispatch},
    native_filter::Value,
};
use std::collections::{BinaryHeap, VecDeque};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn run(index: usize, n: u8, head: usize, wanted: u64, mode: u8) {
    let mut groups = VecDeque::new();
    for x in 1u8..=3 {
        let mut rows = VecDeque::with_capacity(n as usize + 1);
        for _ in 0..head {
            rows.push_back((
                0,
                Value {
                    prefix: [0; 2],
                    selection: 0,
                    suffix: [0; 8],
                },
            ));
            rows.pop_front();
        }
        for k in 1..=n {
            let mut bytes: [u8; 88] = std::array::from_fn(|j| x + k - 1 + j as u8);
            bytes[0] = x;
            bytes[1] = k;
            bytes[8] = (x + k - 1) % 2;
            let word = |i: usize| u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap());
            let selection = if (x + k) % 3 >= mode {
                wanted
            } else {
                wanted ^ 1
            };
            rows.push_back((
                u64::from(k),
                Value {
                    prefix: [word(0), word(1)],
                    selection,
                    suffix: std::array::from_fn(|i| word(i + 3)),
                },
            ));
        }
        groups.push_back(([x; 20], Map::Ring(rows)));
    }
    let mut state = State {
        pending: BinaryHeap::new(),
        live: Map::Tree(Default::default()),
        filtered: Map::Ring(groups),
    };
    print!("{index} {n} {head} {wanted} {mode}");
    dispatch(&mut state, wanted, 0, 0, |s, address, key, reason, _, _| {
        let v = s.take_filtered(address, key).unwrap();
        let body: Vec<_> = v
            .prefix
            .iter()
            .chain([&v.selection])
            .chain(&v.suffix)
            .flat_map(|w| w.to_le_bytes())
            .collect();
        let market = if index % 2 == 0 {
            (v.selection / 10000) as i64
        } else {
            -1
        };
        let mut front = 4u64.to_le_bytes().to_vec();
        front.extend((0..120).map(|j| address[0] * 7 + key as u8 + j));
        front.extend(reason.to_le_bytes());
        let mut back = key.to_le_bytes().to_vec();
        back.extend(0..12);
        back.extend(address);
        print!(" {market}:{}/{}/{}", hex(&body), hex(&front), hex(&back));
    });
    let Map::Ring(groups) = state.filtered else {
        panic!()
    };
    for (a, rows) in groups {
        print!(" |{}", a[0]);
        let Map::Ring(rows) = rows else { panic!() };
        for (k, _) in rows {
            print!(":{k}");
        }
    }
    println!();
}
fn main() {
    for index in 0..4 {
        for n in [1, 2, 5, 9] {
            for head in [0, n as usize] {
                for wanted in [0, 9999, 10000, 39999] {
                    for mode in 0..=3 {
                        run(index, n, head, wanted, mode);
                    }
                }
            }
        }
    }
}
