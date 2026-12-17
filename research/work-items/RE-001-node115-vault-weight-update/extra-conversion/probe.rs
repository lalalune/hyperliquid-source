use std::collections::VecDeque;
use std::io::{self, BufRead};
use weights::amount::AmountStore;

fn store<const N: usize>(shape: u64, value: u64, lane: usize) -> AmountStore<N> {
    let rows = (0..7).map(|i| {
        let mut row = [13; N];
        row[lane] = if i == 4 { value } else { 101 };
        (2 * i + shape % 2, row)
    });
    if shape < 2 {
        AmountStore::Tree(rows.collect())
    } else {
        let mut ring = VecDeque::with_capacity(9);
        ring.resize(6, (0, [0; N]));
        for _ in 0..6 {
            ring.pop_front();
        }
        ring.extend(rows);
        AmountStore::Ring(ring)
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let fields = line.unwrap();
        let v: Vec<u64> = fields
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect();
        let up = v[4] != 0;
        let users = store::<4>(v[0], v[2], if up { 1 } else { 3 });
        let factors = store::<22>(v[1], v[3], if up { 11 } else { 15 });
        match users.convert(&factors, 8, up) {
            Ok(x) => println!("0 {x}"),
            Err(e) => println!("1 {}", e as u8),
        }
    }
}
