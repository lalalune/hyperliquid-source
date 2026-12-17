use leaf::{Stamp, State, compact, extended};
use std::io::BufRead;

fn view<const N: usize>(v: &[u64]) -> State<N> {
    let key = |i: usize| Stamp(v[i] as i32, v[i + 1] as u32, v[i + 2] as u32);
    State {
        prefix: [0; 2],
        base: v[8],
        reserved: [0; 2],
        counter: v[7],
        spare: [0; 6],
        current: key(1),
        gap: [0; N],
        minimum: v[9],
        tail: [0; 100],
        required: key(4),
    }
}
fn main() {
    for line in std::io::stdin().lock().lines() {
        let row = line.unwrap();
        let v: Vec<u64> = row
            .trim_matches(['[', ']'])
            .split(',')
            .map(|s| s.parse().unwrap())
            .collect();
        let answer = match v[0] {
            0 | 1 => compact(&view(&v)),
            2 => extended(&view(&v)),
            _ => panic!("unknown layout"),
        };
        println!("{answer}");
    }
}
