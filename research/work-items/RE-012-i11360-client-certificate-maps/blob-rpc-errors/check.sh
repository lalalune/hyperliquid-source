#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
python3 -B "$p/errors.py"
d=work/i11360/build
cargo +1.95.0 build -q --offline --locked --manifest-path src/node115-client-block-success/Cargo.toml --target-dir "$d"
rustc +1.95.0 --edition 2024 -L dependency="$d/debug/deps" --extern wire="$d/debug/libnode115_client_block_success.rlib" -o "$d/blob_errors" - <<'RS'
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines().skip(1) {
        let line = line.unwrap();
        let v: Vec<_> = line.split('\t').collect();
        let payload: Vec<_> = (4..v[1].len()).step_by(2)
            .map(|i| u8::from_str_radix(&v[1][i..i+2],16).unwrap()).collect();
        let out = wire::decode_payload_prefix_metered(&payload, Some(v[2].parse().unwrap()), 8);
        assert_eq!(out.charged.to_string(), v[3]);
        assert_eq!(out.remaining.len().to_string(), v[4]);
        assert_eq!(out.remaining, &payload[payload.len()-out.remaining.len()..]);
        let actual = match out.result {
            Ok(clients) => {
                let rows = &clients[0].attachments;
                assert_eq!(rows.len(), payload[73] as usize);
                for row in rows {
                    assert_eq!(row.hash, std::array::from_fn(|i| i as u8));
                    assert_eq!(row.bytes, b"abc");
                }
                format!("clients:{}",clients.len())
            },
            Err(e) => format!("{e:?}"),
        };
        let expected = match v[5] {
            "limit" => "U64(Limit)".to_string(),
            s if s.starts_with("short:") => format!("U64(UnexpectedEnd {{ additional: {} }})", &s[6..]),
            "blob" => {
                let n = payload[73] as usize;
                let size = v[3].parse::<u64>().unwrap() - (254 + 43*(n as u64-1));
                format!("UnexpectedEnd {{ additional: {} }}",size-out.remaining.len() as u64)
            },
            s if s.starts_with("integer:3:") => format!("U64(Invalid {{ expected_raw: 3, found_raw: {} }})", &s[10..]),
            s => s.to_owned(),
        };
        assert_eq!(actual,expected);
        println!("{} {} {} {} -> {}",v[0],v[3],v[4],v[5],actual);
    }
}
RS
"$d/blob_errors" < "$p/vectors.tsv"
