#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
s=src/node115-nonce-key-decode
b=artifacts/node/115/hl-node
mkdir -p work
bash "$p/../extra-list/replay.sh" >work/extra-map-prior
head -15 work/extra-map-prior
grep 'test result:' work/extra-map-prior
tail -1 work/extra-map-prior
sha256sum "$s"/sequence/{pending/main_map,pending}.rs
r=$s/target/release
rustc +1.95.0 --edition 2021 "$p/probe.rs" -L dependency="$r/deps" --extern node115_nonce_key_decode="$r/libnode115_nonce_key_decode.rlib" -o work/l1-extra-map
readelf -wf "$b" | grep -E 'pc=0*(1d7f620|1f2bd40|1ed1180|1e2c090|2b56ae0|1dc79c0|2b6c4c0|26f37a0)\.' >work/extra-map-fdes
readelf -rW "$b" | grep -E '^0*64df508 .*GLOB_DAT .*memcpy@GLIBC_2.14 '
python3 "$p/check.py" "$b"
