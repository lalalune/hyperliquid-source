#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
python3 -B "$p/wire.py"
d=work/i11360/build
cargo +1.95.0 build -q --offline --locked --manifest-path src/node115-gossip-response-composed/Cargo.toml --target-dir "$d"
rustc +1.95.0 --edition 2024 -L dependency="$d/debug/deps" --extern wire="$d/debug/libnode115_gossip_response_composed.rlib" -o "$d/canonical" - <<'RS'
use std::io::{self, BufRead};
use wire::{decode_prefix_with_success as read, ComposedResponse::ClientBlocksSuccess};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i+2],16).unwrap()).collect()
}

fn main() {
    for line in io::stdin().lock().lines().skip(1) {
        let line = line.unwrap();
        let v: Vec<_> = line.split('\t').collect();
        let n: usize = v[0].parse().unwrap();
        let input = hex(v[1]);
        let limit: u64 = v[2].parse().unwrap();
        let out = read(&input, Some(limit), 0);
        assert_eq!(out.charged.to_string(), v[3]);
        assert_eq!(out.remaining.len().to_string(), v[4]);
        assert_eq!(out.remaining, &input[input.len()-out.remaining.len()..]);
        if v[5] == "limit" {
            assert_eq!(format!("{:?}", out.result.unwrap_err()), "ClientBlocksSuccess(U64(Limit))");
        } else {
            let ClientBlocksSuccess(clients) = out.result.as_ref().unwrap() else {panic!()};
            assert_eq!(clients.len(),1);
            assert_eq!(clients[0].attachments.len(),1);
            let row = &clients[0].attachments[0];
            assert_eq!(row.hash,std::array::from_fn(|i| i as u8));
            assert_eq!(row.bytes,(0..n).map(|i| i as u8).collect::<Vec<_>>());
            let encoded = hex(v[6]);
            let again = read(&encoded, Some(limit), 0);
            assert_eq!(again.result,out.result);
            assert_eq!(again.charged,out.charged);
            assert!(again.remaining.is_empty());
            let mut corrupt = encoded.clone();
            corrupt[108] = 255; // replace the blob length marker
            let bad = read(&corrupt, Some(limit), 0);
            assert_eq!(bad.charged,254);
            assert_eq!(bad.remaining,&corrupt[if corrupt.len()<117 {109} else {108}..]);
            assert_eq!(format!("{:?}",bad.result.unwrap_err()),
                format!("ClientBlocksSuccess(U64(Invalid {{ expected_raw: {}, found_raw: 12 }}))",if corrupt.len()-109 < 8 {3} else {2}));
            let next = read(out.remaining, Some(16), 0);
            assert_eq!(next.result, Ok(ClientBlocksSuccess(vec![])));
            assert_eq!(next.charged,16);
            assert!(next.remaining.is_empty());
        }
        println!("n={n} input={} budget={limit} charged={} left={} {} writer={}",
            input.len(),out.charged,out.remaining.len(),v[5],v[6].len()/2);
    }
}
RS
"$d/canonical" < "$p/vectors.tsv"
