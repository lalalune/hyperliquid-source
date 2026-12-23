#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
b=work/i11360/frame-slice
mkdir -p "$b"
python3 -B "$p/slice.py" >"$b/rows" 2>"$b/native" || { cat "$b/native"; exit 1; }
diff -u "$p/vectors.tsv" "$b/rows"
diff -u "$p/native.txt" "$b/native"
for crate in frame-stream gossip-response-composed; do
    cargo +1.95.0 build -q --locked --offline --manifest-path "src/node115-$crate/Cargo.toml" --target-dir "$b"
done
rustc +1.95.0 --edition 2024 -L dependency="$b/debug/deps" \
    --extern frame="$b/debug/libnode115_frame_stream.rlib" \
    --extern rpc="$b/debug/libnode115_gossip_response_composed.rlib" -o "$b/check" - <<'RS'
use std::io::{self,BufRead};
use frame::{FrameReader, Status};
use rpc::{decode_prefix_with_success as decode, ComposedResponse};
const LIMIT:u64 = 20_000_000;

fn main() {
    for line in io::stdin().lock().lines().skip(1) {
        let line = line.unwrap();
        let v:Vec<_> = line.split('\t').collect();
        let bytes:Vec<_> = (0..v[0].len()).step_by(2)
            .map(|i| u8::from_str_radix(&v[0][i..i+2],16).unwrap()).collect();
        let end = bytes.len()-8;
        for split in 0..end {
            let mut r = FrameReader::new(LIMIT);
            let first = r.feed(&bytes[..split]);
            assert_eq!(first.status,Status::Pending);
            assert_eq!(first.consumed,split);
            let last = r.feed(&bytes[split..]);
            assert_eq!(last.consumed+split,end);
            let Status::Complete(body) = last.status else {panic!()};
            assert_eq!(body.len().to_string(),v[3]);
            let out = decode(&body,Some(LIMIT),0);
            let expected = v[4].split(':').nth(1).unwrap();
            assert_eq!(format!("{:?}",out.result.unwrap_err()),
                format!("ClientBlocksSuccess(U64(Invalid {{ expected_raw: {expected}, found_raw: 12 }}))"));
            assert_eq!(out.charged,254);
            let next = FrameReader::new(LIMIT).feed(&bytes[end..]);
            assert_eq!(next.consumed,8);
            let Status::Complete(second) = next.status else {panic!()};
            assert_eq!(decode(&second,Some(LIMIT),0).result,Ok(ComposedResponse::ClientBlocksSuccess(vec![])));
        }
        println!("splits={end} body={} bounded={} joined={}",v[3],v[4],v[5]);
    }
}
RS
"$b/check" < "$b/rows"
