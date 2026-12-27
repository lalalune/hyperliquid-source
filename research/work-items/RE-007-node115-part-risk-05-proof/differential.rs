//! Check both public projections against an external, integer-only oracle.
use ratio::{checked_ratio, project_ratio};
use std::io::{self, BufRead};

fn main() {
    let mut rows = 0;
    for line in io::stdin().lock().lines() {
        let row = line.unwrap();
        let mut v = row
            .split_ascii_whitespace()
            .map(|s| s.parse::<u64>().unwrap());
        let (n, d) = (v.next().unwrap(), v.next().unwrap());
        let expected = (v.next().unwrap(), v.next().unwrap());
        assert_eq!(v.next(), None);
        let projected = project_ratio(n, d);
        let (status, value) = checked_ratio(f64::from_bits(n), f64::from_bits(d));
        assert_eq!((projected.rax, projected.xmm0_bits), expected, "{row}");
        assert_eq!((status, value.to_bits()), expected, "{row}");
        rows += 1;
    }
    println!("{rows}");
}
