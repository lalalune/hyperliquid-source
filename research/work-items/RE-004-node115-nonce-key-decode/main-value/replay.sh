#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
s=src/node115-nonce-key-decode
b=artifacts/node/115/hl-node
mkdir -p work
bash "$p/../reverse-map/replay.sh" >work/main-value-prior
head -15 work/main-value-prior
grep 'test result:' work/main-value-prior
tail -1 work/main-value-prior
sha256sum "$s"/sequence/{pending/main_agent,pending}.rs
r=$s/target/release
rustc +1.95.0 --edition 2021 "$p/probe.rs" -L dependency="$r/deps" --extern node115_nonce_key_decode="$r/libnode115_nonce_key_decode.rlib" -o work/l1-main-value
readelf -wf "$b" | grep -E 'pc=0*(1dd6940|1f5c340|22a9510)\.' >work/main-value-fdes
python3 "$p/check.py" "$b"
