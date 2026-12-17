use node115_fee_active_scaling::VolumeIndex;
use std::{
    io::{self, BufRead},
    num::NonZeroI32,
};
fn main() {
    for line in io::stdin().lock().lines() {
        let input = line.unwrap();
        let mut args = input.split_whitespace().map(|n| n.parse::<u32>().unwrap());
        let n = args.next().unwrap();
        let mut map = VolumeIndex::Tree(
            (0..n)
                .map(|j| {
                    (
                        NonZeroI32::new(4 * j as i32 - 62).unwrap(),
                        [j as u64 + 1, 1000 + j as u64],
                    )
                })
                .collect(),
        );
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
        let rows: Vec<_> = match map {
            VolumeIndex::Tree(t) => t.into_iter().collect(),
            VolumeIndex::Ring(r) => r.into(),
        };
        for (k, [a, b]) in rows {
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
