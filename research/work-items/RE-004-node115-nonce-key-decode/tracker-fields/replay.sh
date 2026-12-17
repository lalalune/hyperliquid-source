#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
c=src/node115-nonce-key-decode
b=artifacts/node/115/hl-node
mkdir -p work
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
bash "$p/../positional-parent/replay.sh" >work/tracker-prior
head -12 work/tracker-prior
grep '^slot ' work/tracker-prior
sha256sum "$c"/{sequence.rs,sequence/tracker.rs,Cargo.lock}
r=$c/target/release
rustc +1.95.0 --edition 2021 "$p/probe.rs" -L dependency="$r/deps" --extern node115_nonce_key_decode="$r/libnode115_nonce_key_decode.rlib" -o work/tracker-probe
readelf -wf "$b" | grep -E 'pc=0*(1ed1180|1e33cd0|2b4e850)\.' >work/tracker-fdes
python3 "$p/check.py" "$b"
