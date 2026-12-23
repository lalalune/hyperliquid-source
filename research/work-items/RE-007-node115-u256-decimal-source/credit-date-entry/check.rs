#[allow(dead_code)]
#[path = "../../../../src/node115-u256-decimal-scale/src/lib.rs"]
mod scale;
use scale::{
    CreditQueue::{Ring, Tree},
    ScaledRow,
};
use std::collections::VecDeque;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut words = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let tree = words.next().unwrap();
        let date = words.next().unwrap() as u32;
        let flag = words.next().unwrap() as u8;
        let adjusted = words.next().unwrap();
        let data: Vec<_> =
            std::iter::from_fn(|| Some((words.next()? as u32, words.next()?))).collect();
        let mut queue = if tree == 1 {
            Tree(data.into_iter().map(|(d, v)| (d as i32, v)).collect())
        } else {
            let mut ring = VecDeque::with_capacity(data.len() + 2);
            ring.resize(ring.capacity() / 2, (0, 0));
            let skip = ring.len();
            ring.push_back((0, 0));
            ring.drain(..skip);
            ring.extend(data);
            ring.pop_front();
            Ring(ring)
        };
        let mut carries = 0;
        let row = ScaledRow {
            flag,
            adjusted,
            amount: 99,
            forwarded: 17,
        };
        let hit = queue.credit_date(date, row, || carries += 1);
        let output: Vec<_> = match &queue {
            Tree(t) => t.iter().map(|(&d, &v)| (d as u32, v)).collect(),
            Ring(r) => r.iter().copied().collect(),
        };
        println!(
            "{} {} {} {:?}",
            hit as u8,
            carries,
            matches!(queue, Tree(_)) as u8,
            output
        );
    }
}
