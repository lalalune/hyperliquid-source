#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
s=src/node115-nonce-key-decode
b=artifacts/node/115/hl-node
mkdir -p work
bash "$p/../removal-clock/replay.sh" >work/reverse-prior
head -15 work/reverse-prior
grep 'test result:' work/reverse-prior
tail -1 work/reverse-prior
sha256sum "$s"/sequence/{pending/reverse,tracker}.rs
r=$s/target/release
rustc +1.95.0 --edition 2021 "$p/probe.rs" -L dependency="$r/deps" --extern node115_nonce_key_decode="$r/libnode115_nonce_key_decode.rlib" -o work/l1-reverse
readelf -wf "$b" | grep -E 'pc=0*(1ed1180|1e30f40|2b5c3e0|1dd99b0|2b6baf0|26f5330)\.' >work/reverse-fdes
python3 "$p/check.py" "$b"
