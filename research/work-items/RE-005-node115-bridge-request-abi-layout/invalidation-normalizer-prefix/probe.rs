use node115_bridge_request_abi::invalidation::{unwind_normalization, Normalizing::*};
use std::io::stdin;

fn main() {
    for line in stdin().lines() {
        let [base, children, count, stage, index]: [u64; 5] = line
            .unwrap()
            .split_whitespace()
            .map(|v| v.parse().unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let point = match stage {
            0 => Label,
            1 => Array,
            2 => Scalar { children, count },
            3 => Element { index, count },
            _ => unreachable!(),
        };
        unwind_normalization(
            base,
            point,
            |ptr| print!(" v{ptr:x}"),
            |ptr, size| print!(" f{ptr:x}/{size}"),
        );
        println!();
    }
}
