use std::{
    collections::{BTreeMap, VecDeque},
    io::{self, BufRead},
};
fn main() {
    let mut n = 0;
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let v: Vec<i128> = line
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect();
        let mut row = [0; 72];
        row[24..32].copy_from_slice(&(v[0] as u64).to_le_bytes());
        let rows = VecDeque::from([row]);
        let value = vault_amount::follower_equity(
            &[0; 184],
            &vault_lockup::Users::Deque(&rows),
            &[0; 20],
            &BTreeMap::new(),
            |_| v[1] as i64,
        )
        .unwrap();
        assert_eq!(value, v[2] as u64);
        n += 1;
    }
    println!("{n} products verified");
    assert_eq!(n, 10330);
}
