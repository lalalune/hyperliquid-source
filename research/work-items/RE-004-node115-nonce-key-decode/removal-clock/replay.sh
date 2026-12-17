#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
s=src/node115-nonce-key-decode
b=artifacts/node/115/hl-node
mkdir -p work
sha256sum "$b" "$s"/{Cargo.toml,Cargo.lock,sequence/pending.rs} src/node115-{time-producer/src/lib,checkpoint-clock-text/src/ingress}.rs
python3 -B research/work-items/RE-009-node115-json-time-format-items/verify.py
python3 -B "$p/../verify.py" | diff - "$p/../verification.json"
rustc +1.95.0 -V
python3 -V
readelf -v | head -1
opts=(--offline --locked --manifest-path "$s/Cargo.toml" --all-features)
cargo +1.95.0 fmt --manifest-path "$s/Cargo.toml" --check
cargo +1.95.0 test -q "${opts[@]}"
cargo +1.95.0 test -q "${opts[@]}" --release
cargo +1.95.0 clippy -q "${opts[@]}" --all-targets -- -D warnings
cargo +1.95.0 build -q "${opts[@]}" --release
r=$s/target/release
rustc +1.95.0 --edition 2021 "$p/probe.rs" -L dependency="$r/deps" --extern node115_nonce_key_decode="$r/libnode115_nonce_key_decode.rlib" -o work/l1-clock
readelf -wf "$b" | grep -E 'pc=0*(1e3e040|26f99a0|1620be0|1627e60|1627430|1627d60)\.' >work/l1-clock-fdes
readelf -rW "$b" | grep -E '^0*64e1260 .*RELATIVE +1627e60$'
python3 "$p/check.py" "$b"
