#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
b=work/i11360/request-result
mkdir -p "$b"
python3 -B "$p/result.py" >"$b/rows" 2>"$b/native" || { tail "$b/native"; exit 1; }
diff -u "$p/frames.log" "$b/rows"
diff -u "$p/native.txt" "$b/native"
cargo +1.95.0 build --offline --locked --quiet --manifest-path src/bincode-fork/Cargo.toml --target-dir "$b"
rustc +1.95.0 --edition 2024 -L dependency="$b/debug/deps" \
 --extern fork="$b/debug/libbincode_fork.rlib" -o "$b/check" - <<'RS'
use fork::error::{DecodeError, IntegerType};
use std::io::{self, BufRead};

fn main() {
    let mut counts = [0;2];
    for line in io::stdin().lock().lines().take(36) {
        let line = line.unwrap();
        let fields: Vec<_> = line.split_whitespace().collect();
        let tag = match fields[2] {
            "integer:2:12" => 2,
            "integer:3:12" => 3,
            _ => panic!("unexpected diagnostic"),
        };
        counts[usize::from(tag-2u8)] += 1;
        let diagnostic = DecodeError::InvalidIntegerType {
            expected: IntegerType::from_raw(tag).unwrap(),
            found: IntegerType::from_raw(12).unwrap(),
        };
        let inner = format!("TcpRead::bincode err: {diagnostic}");
        let outer = format!("request err: {inner}");
        assert_eq!(outer, &line[line.find("request err: ").unwrap()..]);
        assert_eq!(outer.capacity(), fields[4].parse::<usize>().unwrap());
        assert_eq!(outer.len(), fields[5].parse::<usize>().unwrap());
        assert_eq!((inner.capacity(),inner.len()),(88,75));
    }
    assert_eq!(counts,[13,23]);
    println!("Rust fork nested formatting matches bytes, lengths and final capacities U32={} U64={}",counts[0],counts[1]);
}
RS
"$b/check" <"$b/rows"
