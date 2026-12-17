// RE-015 #3921. Normalized words at the second collector boundary.
// All addresses are synthetic integers. No target object is dereferenced.
use std::io::{self, BufRead};

fn collector([capacity, base, head, count]: [u64; 4]) -> [u64; 9] {
    if capacity == 1 << 63 {
        let present = u64::from(base != 0);
        return [
            present,
            0,
            base,
            head,
            present,
            0,
            base,
            head,
            if present == 1 { count } else { 0 },
        ];
    }
    let start = if count == 0 { 0 } else { head % capacity };
    let first = count.min(capacity - start);
    let second = count - first;
    let at = |index| base + 72 * index;
    let end = at(start + first);
    [2, at(start), end, base, at(second), 0, end, base, second]
}

fn main() {
    for line in io::stdin().lock().lines() {
        let fields: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        for word in collector(fields.try_into().unwrap()) {
            print!("{word} ");
        }
        println!();
    }
}
