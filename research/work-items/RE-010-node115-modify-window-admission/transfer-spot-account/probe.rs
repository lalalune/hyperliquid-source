use node115_modify_window_admission::{spot::Spot, spot_account::Accounts};
use std::{collections::VecDeque, io::stdin};

fn main() {
    let rows: Vec<_> = (0..3)
        .map(|i| VecDeque::from([[7, 1000 + i, i, 0]]))
        .collect();
    for line in stdin().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let mut next = || fields.next().unwrap();
        let (n, pos, value, token, h) = (next(), next(), next(), next(), next());
        let mut key = [0; 20];
        key[pos as usize] = value as u8;
        let entries: Vec<_> = (0..n as usize)
            .map(|i| {
                let mut k = [0; 20];
                k[pos as usize] = i as u8;
                (k, Spot::Deque(&rows[i]))
            })
            .collect();
        let controls: Vec<_> = (0..80).map(|_| next() as u8).collect();
        let indices: Vec<_> = (0..64).map(|_| next() as usize).collect();
        let map = Accounts {
            entries: &entries,
            controls: &controls,
            indices: &indices,
        };
        let mut calls = 0;
        let pair = map.pair(&key, token, |k| {
            assert_eq!(k, &key);
            calls += 1;
            h
        });
        println!("{} {:?}", calls, pair);
    }
}
