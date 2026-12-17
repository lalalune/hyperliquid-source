use node115_staking_projection::profiles::vote::store::acquire::*;
use std::io::{self, Read};
#[derive(Debug)]
struct Pair([[u64; 4]; 2]);
impl Default for Pair {
    fn default() -> Self {
        Self([[0, 1, 0, 0]; 2])
    }
}
fn main() {
    let mut data = [0; 5];
    while io::stdin().read_exact(&mut data).is_ok() {
        let [tree, n, head, query, mode] = data;
        let entries = (0..n).map(|i| {
            (
                2 * i as u64,
                Epoch {
                    pending: mode & 1 != 0,
                    pair: (mode & 2 != 0).then(|| Pair([[8, 5000 + i as u64, 0, 1]; 2])),
                },
            )
        });
        let mut store = if tree != 0 {
            Epochs::Tree(entries.collect())
        } else {
            let mut rows = std::collections::VecDeque::with_capacity(68);
            for _ in 0..head {
                rows.push_back((0, Epoch::default()));
                rows.pop_front();
            }
            rows.extend(entries);
            Epochs::Ring(rows)
        };
        let (flag, pair) = store.acquire(query.into());
        print!("{} ", *flag as u8);
        for x in pair.0.iter().flatten() {
            print!("{x} ");
        }
        *flag = false;
        pair.0[1][3] = 17;
        let (kind, len, idx) = match &store {
            Epochs::Ring(r) => (
                0,
                r.len(),
                r.iter().position(|x| x.0 == query as u64).unwrap(),
            ),
            Epochs::Tree(t) => (
                1,
                t.len(),
                t.keys().position(|&x| x == query as u64).unwrap(),
            ),
        };
        println!("{kind} {len} {idx}");
        let (flag, pair) = store.acquire(query.into());
        assert!(!*flag && pair.0[1][3] == 17);
    }
}
