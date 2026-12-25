#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
b=work/i11360/lz4-length
mkdir -p "$b"
python3 -B "$p/length.py" >"$b/rows" 2>"$b/native" || { cat "$b/native"; exit 1; }
diff -u "$p/vectors.tsv" "$b/rows"
diff -u "$p/native.txt" "$b/native"
for crate in frame-stream gossip-response-composed; do
    cargo +1.95.0 build -q --locked --offline --manifest-path "src/node115-$crate/Cargo.toml" --target-dir "$b"
done
rustc +1.95.0 --edition 2024 -L dependency="$b/debug/deps" \
    --extern frame="$b/debug/libnode115_frame_stream.rlib" \
    --extern rpc="$b/debug/libnode115_gossip_response_composed.rlib" -o "$b/check" - <<'RS'
use std::io::{self,BufRead};
use frame::{FrameReader, Status, FrameError, DecodeCounts};
const LIMIT:u64 = 20_000_000;
fn main() {
    for line in io::stdin().lock().lines().skip(1) {
        let line = line.unwrap();
        let v: Vec<_> = line.split('\t').collect();
        let pair:Vec<_> = (0..v[0].len()).step_by(2)
            .map(|i| u8::from_str_radix(&v[0][i..i+2],16).unwrap()).collect();
        let mut reader = FrameReader::new(LIMIT);
        let mut outcome = reader.feed(&pair[..9]);
        assert_eq!(outcome.status, Status::Pending);
        outcome = reader.feed(&pair[9..]);
        assert_eq!(outcome.consumed+9,pair.len()-8);
        if v[2]=="-" {
            let Status::Failed(FrameError::Decode(e)) = outcome.status else {panic!()};
            assert_eq!(format!("{e:?}"),"Output");
            assert_eq!(reader.decode_counts(),DecodeCounts::default());
            println!("capacity={} native={} Rust={e:?}",v[1],v[4]);
            continue
        }
        let Status::Complete(data) = outcome.status else {panic!()};
        assert_eq!(data.len().to_string(),v[2]);
        let counts = reader.decode_counts();
        assert_eq!(counts.decoded_bytes,data.len() as u64);
        assert_eq!(counts.encoded_bytes,(pair.len()-13) as u64);
        assert_eq!(counts.operations,1);
        let out = rpc::decode_prefix_with_success(&data,Some(LIMIT),0);
        let expected = v[4].split(':').nth(1).unwrap();
        assert_eq!(format!("{:?}",out.result.unwrap_err()),
            format!("ClientBlocksSuccess(U64(Invalid {{ expected_raw: {expected}, found_raw: 12 }}))"));
        println!("capacity={} encoded={} decoded={} error={} control={}",
            v[1],counts.encoded_bytes,v[2],v[4],v[5]);
    }
}
RS
"$b/check" < "$b/rows"
