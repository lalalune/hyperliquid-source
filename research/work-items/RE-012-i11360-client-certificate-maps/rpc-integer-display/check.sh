#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
b=work/i11360/integer-display
mkdir -p "$b"
python3 -B "$p/display.py" >"$b/rows" 2>"$b/native" || { cat "$b/native"; exit 1; }
diff -u "$p/vectors.tsv" "$b/rows"
diff -u "$p/native.txt" "$b/native"
cargo +1.95.0 build --locked --offline --quiet --manifest-path src/bincode-fork/Cargo.toml --target-dir "$b"
rustc +1.95.0 --edition 2024 -L dependency="$b/debug/deps" \
  --extern fork="$b/debug/libbincode_fork.rlib" -o "$b/check" - <<'RS'
use fork::error::{DecodeError, IntegerType};
use fork::wire_compat::tcp_bincode_error::{convert, Boundary};
use std::io::{self,BufRead};

fn main() {
    let mut count = 0;
    let mut rejected = 0;
    for line in io::stdin().lock().lines().skip(1) {
        let line = line.unwrap();
        let mut it = line.split('\t');
        let e:u8 = it.next().unwrap().parse().unwrap();
        let f:u8 = it.next().unwrap().parse().unwrap();
        let target = it.next().unwrap();
        assert_eq!(count, usize::from(e)*13+usize::from(f));
        let mut raw = [0;24];
        raw[..3].copy_from_slice(&[3,e,f]);
        let diagnostic = DecodeError::InvalidIntegerType {
            expected: IntegerType::from_raw(e).unwrap(),
            found: IntegerType::from_raw(f).unwrap(),
        };
        assert_eq!(format!("TcpRead::bincode err: {diagnostic:?}"),target);
        assert_eq!(format!("TcpRead::bincode err: {diagnostic}"),target);
        match convert(&raw,vec![0xff]) {
            Ok(o) => assert_eq!(o.error.message(),target),
            Err(b) => {
                assert!(e==12 || f==12);
                assert_eq!(b.boundary,Boundary::UnsupportedIntegerType(12));
                assert_eq!(b.frame,[0xff]);
                rejected += 1;
            }
        }
        if (e==2 || e==3) && f==12 { println!("{e}/{f} {target}"); }
        count += 1;
    }
    assert_eq!((count,rejected),(169,25));
    assert!(IntegerType::from_raw(13).is_none());
    println!("fork_debug_match={count} tcp_match={} tcp_boundary={rejected}",count-rejected);
}
RS
"$b/check" < "$b/rows"
awk '$5=="integer:2:12"{a++} $5=="integer:3:12"{b++}
END{if(a!=13 || b!=23 || NR!=38) exit 1; print "B2 U32/Reserved=" a " U64/Reserved=" b}' "$p/../rpc-error-release/offline.log"
