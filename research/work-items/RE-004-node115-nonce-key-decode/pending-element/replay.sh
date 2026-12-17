#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
s=src/node115-nonce-key-decode
b=artifacts/node/115/hl-node
mkdir -p work
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
bash "$p/../tracker-object/replay.sh" >work/removal-prior
head -12 work/removal-prior
tail -4 work/removal-prior
sha256sum "$s"/{lib.rs,quoted.rs,tuple.rs,sequence.rs,sequence/pending.rs,Cargo.lock}
r=$s/target/release
rustc +1.95.0 --edition 2021 "$p/probe.rs" -L dependency="$r/deps" --extern node115_nonce_key_decode="$r/libnode115_nonce_key_decode.rlib" -o work/removal-probe
readelf -rW "$b" | grep -E '^0*(64dfb50|64e08f8) '
readelf -wf "$b" | grep -E 'pc=0*(1e3c060|1e3e040|243d6e0|1dd1000|1d77cf0|1dbe700)\.' >work/removal-fdes
python3 "$p/check.py" "$b"
