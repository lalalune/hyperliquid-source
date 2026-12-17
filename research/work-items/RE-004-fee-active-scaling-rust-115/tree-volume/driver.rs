use node115_fee_active_scaling::VolumeIndex;
use std::{
    collections::VecDeque,
    io::{self, BufRead},
    num::NonZeroI32,
};
fn main() {
    for line in io::stdin().lock().lines() {
        let input = line.unwrap();
        let mut args = input.split_whitespace().map(|n| n.parse::<u32>().unwrap());
        let mut rows = VecDeque::from(vec![(NonZeroI32::MIN, [0; 2]); 67]);
        rows.rotate_left(args.next().unwrap() as usize);
        rows.truncate(64);
        for (j, row) in rows.iter_mut().enumerate() {
            *row = (
                NonZeroI32::new(4 * j as i32 - 126).unwrap(),
                [j as u64 + 1, j as u64 + 1000],
            );
        }
        let mut map = VolumeIndex::Ring(rows);
        let mut trace = Vec::new();
        for bits in args {
            let pair = map.entry(NonZeroI32::new(bits as i32).unwrap());
            let [a, b] = *pair;
            *pair = [a + 3, b + 7];
            let (tree, n) = match &map {
                VolumeIndex::Ring(r) => (0, r.len()),
                VolumeIndex::Tree(t) => (1, t.len()),
            };
            trace.extend([tree, n as u64, a, b]);
        }
        let VolumeIndex::Tree(tree) = map else {
            panic!()
        };
        for (k, [a, b]) in tree {
            trace.extend([k.get() as u32 as u64, a, b]);
        }
        println!(
            "{}",
            trace
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(" ")
        );
    }
}
