use std::{
    collections::VecDeque,
    io::{self, BufRead},
};
use vault_account::{account_amount, AccountRows::Deque};
fn main() {
    let mut n = 0;
    let p = VecDeque::from([[0; 40]]);
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let v: Vec<i128> = line
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect();
        let mut row = [0; 32];
        row[8..16].copy_from_slice(&(v[1] as u64).to_le_bytes());
        let rows = VecDeque::from([row]);
        let value = account_amount(v[0] as i64, &Deque(&rows), &Deque(&p), || {
            (v[2] as u8, v[3] as u64)
        })
        .unwrap();
        assert_eq!(value, v[4] as i64);
        n += 1;
    }
    println!("{n} valuations verified");
    assert_eq!(n, 10800);
}
