#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
c=src/node115-nonce-key-decode
b=artifacts/node/115/hl-node
mkdir -p work
echo "RE-010 #3914 Linux x86-64 #115 bash $p/replay.sh"
bash "$p/../positional-nonce/replay.sh" >work/parent-prior
head -12 work/parent-prior
tail -3 work/parent-prior
r=$c/target/release
rustc +1.95.0 --edition 2021 "$p/probe.rs" -L dependency="$r/deps" --extern node115_nonce_key_decode="$r/libnode115_nonce_key_decode.rlib" -o work/parent-probe
work/parent-probe >work/parent-tags
python3 "$p/check.py" "$b"
