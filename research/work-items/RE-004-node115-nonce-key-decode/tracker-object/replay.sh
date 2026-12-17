#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
c=src/node115-nonce-key-decode
b=artifacts/node/115/hl-node
mkdir -p work
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
bash "$p/../tracker-fields/replay.sh" >work/object-prior
head -12 work/object-prior
grep '^slot ' work/object-prior
sha256sum "$c"/{sequence.rs,sequence/tracker.rs,Cargo.lock}
r=$c/target/release
rustc +1.95.0 --edition 2021 "$p/probe.rs" -L dependency="$r/deps" --extern node115_nonce_key_decode="$r/libnode115_nonce_key_decode.rlib" -o work/object-probe
readelf -wf "$b" | grep -E 'pc=0*(1ed1180|1db9350|1d77b70)\.' >work/object-fdes
python3 "$p/check.py" "$b"
