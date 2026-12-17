#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
s=src/node115-nonce-key-decode
b=artifacts/node/115/hl-node
mkdir -p work
bash "$p/../main-value/replay.sh" >work/main-map-prior
head -15 work/main-map-prior
grep 'test result:' work/main-map-prior
tail -1 work/main-map-prior
sha256sum "$s"/sequence/{pending/main_map,pending}.rs
r=$s/target/release
rustc +1.95.0 --edition 2021 "$p/probe.rs" -L dependency="$r/deps" --extern node115_nonce_key_decode="$r/libnode115_nonce_key_decode.rlib" -o work/l1-main-map
readelf -wf "$b" | grep -E 'pc=0*(1ed1180|1e363c0|2b52620|1dd6940|2b6bff0|26f4f20)\.' >work/main-map-fdes
python3 "$p/check.py" "$b"
