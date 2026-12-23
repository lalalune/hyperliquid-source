#[allow(dead_code)]
#[path = "../../../../src/node115-u256-decimal-scale/src/lib.rs"]
mod scale;
use scale::{
    AssetCredit, CreditPass,
    CreditQueue::{Ring, Tree},
};
use std::io::{self, BufRead};
fn main() {
    for input in io::stdin().lock().lines() {
        let args: Vec<u64> = input
            .unwrap()
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect();
        let [
            day,
            prev,
            mode,
            present,
            bits,
            n,
            hit,
            flag,
            kind,
            pending,
            amount,
            tree,
        ] = args[..]
        else {
            panic!()
        };
        let date = day as u32;
        let Some(pass) = CreditPass::new(
            date,
            prev as u32,
            mode as u8,
            (present == 1).then(|| f64::from_bits(bits)),
        ) else {
            println!("skip");
            continue;
        };
        let mut meta = [[0u8; 0x158]; 4];
        meta[3][0x12c] = if kind == 1 { 2 } else { 1 };
        meta[3][0x141] = if kind == 3 { 20 } else { 1 };
        let entries = (0..n).map(|i| {
            (
                date - 16 * ((n - i - hit) as u32),
                if i + hit == n { u64::MAX } else { i + 2 },
            )
        });
        let queue = if tree == 1 {
            Tree(entries.map(|(d, v)| (d as i32, v)).collect())
        } else {
            Ring(entries.collect())
        };
        let mut state = AssetCredit {
            queue,
            pending,
            flag: flag as u8,
        };
        let mut calls = 0;
        let mut row = (0, 0, 0, 0, 0);
        let mut carries = 0;
        let out = pass
            .process(
                3,
                &mut state,
                &meta,
                || {
                    calls += 1;
                    (kind != 2).then_some([amount, 0, 0, 0])
                },
                |d, r| row = (d, r.amount, r.forwarded, r.adjusted, r.flag),
                || carries += 1,
            )
            .unwrap();
        let left: Vec<_> = match &state.queue {
            Ring(q) => q.iter().copied().collect(),
            Tree(q) => q.iter().map(|(&d, &v)| (d as u32, v)).collect(),
        };
        println!(
            "{} {:?} {:?} {} {} {} {:?}",
            calls,
            row,
            out.unwrap_or_default(),
            state.pending,
            carries,
            matches!(state.queue, Tree(_)) as u8,
            left
        );
    }
}
