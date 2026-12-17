#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
s=src/node115-nonce-key-decode
b=artifacts/node/115/hl-node
mkdir -p work
bash "$p/../main-map/replay.sh" >work/extra-list-prior
head -15 work/extra-list-prior
grep 'test result:' work/extra-list-prior
tail -1 work/extra-list-prior
sha256sum "$s"/sequence/{pending/main_agent,pending}.rs
r=$s/target/release
rustc +1.95.0 --edition 2021 "$p/probe.rs" -L dependency="$r/deps" --extern node115_nonce_key_decode="$r/libnode115_nonce_key_decode.rlib" -o work/l1-extra-list
readelf -wf "$b" | grep -E 'pc=0*(1dc79c0|1e30a60|2679b10|1f53530|1e41b20|2425740)\.' >work/extra-list-fdes
readelf -rW "$b" | grep -E '^0*64e08f8 .*RELATIVE +5c56b60$'
python3 "$p/check.py" "$b"
