use node115_bridge_request_abi::invalidation::{unwind_layout, LayoutUnwind::*};
use std::io::stdin;

fn main() {
    for line in stdin().lines() {
        let [base, child, n, words, cap, stage]: [u64; 6] = line
            .unwrap()
            .split_whitespace()
            .map(|v| v.parse().unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let point = match stage {
            0 | 1 => Sizing,
            2 => Writing {
                words,
                capacity: cap.try_into().unwrap(),
            },
            3 => Flattening,
            4 => DroppingArray,
            _ => unreachable!(),
        };
        unwind_layout(base, child, n, point, |ptr, size| print!(" {ptr:x}/{size}"));
        println!();
    }
}
