#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
b=work/i11360/return-clock
mkdir -p "$b"
python3 -B "$q/finish.py" >"$b/rows" 2>"$b/native" || { tail "$b/native"; exit 1; }
diff -u "$q/native.txt" "$b/native"
diff -u "$q/frames.log" "$b/rows"
rustc +1.95.0 --edition 2024 -o "$b/time" - <<'RS'
use std::{io, time::Duration};

fn main() {
    let base = Duration::new(10, 500);
    let mut counts = [0; 3];
    for line in io::stdin().lines() {
        let line = line.unwrap();
        let cols: Vec<_> = line.split_whitespace().collect();
        let now = Duration::new(cols[2].parse().unwrap(), cols[3].parse().unwrap());
        let delta = now.abs_diff(base);
        assert_eq!(cols[4], u8::from(now < base).to_string());
        assert_eq!(cols[5], delta.as_secs().to_string());
        assert_eq!(cols[6], delta.subsec_nanos().to_string());
        counts[if now < base {0} else if now == base {1} else {2}] += 1;
    }
    assert_eq!(counts, [12, 6, 18]);
    println!("Rust duration matched backward/equal/forward {counts:?}, 36 records and 36 corrupt capacity controls passed");
}
RS
"$b/time" <"$b/rows"
