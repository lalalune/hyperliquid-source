#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
w=work/i3919/storage
t=artifacts/node/115/hl-node
mkdir -p "$w"
rustc -V
python3 -V
readelf --version | head -1
sha256sum "$t" src/node115-funding-read-reset/{lib.rs,Cargo.lock} "$p/capacity.rs"
readelf -wf "$t" | grep -E 'pc=000000000(2bdf8f0|5962380|5963650|141e264|6355830|635a7a0|635de30)\.\.' > "$w/fde"
cat "$w/fde"
readelf -Wr "$t" | grep -E '^000000000(64e78a0|64df498|64df480|64df588|64df4a0) | 5962380$' > "$w/slots"
cat "$w/slots"
cargo rustc --quiet --locked --offline --release --manifest-path src/node115-funding-read-reset/Cargo.toml --target-dir "$w" -- --emit=obj
o=$(echo "$w"/release/deps/*reset*.o)
objdump -dr "$o" | grep -B1 '315: R_X86_64_GOTPCREL.*grow_one'
objdump -dr "$o" | grep -A17 '^0*0 <.*grow_one.*47ae17b3aeb58187E>:' | sed "s/[[:space:]]*$//"
rustc --edition 2024 -O "$p/capacity.rs" -L dependency="$w/release/deps" --extern node115_funding_read_reset="$w/release/libnode115_funding_read_reset.rlib" -o "$w/capacity"
python3 "$p/verify.py"
w=work/i3919/storage-thin
RUSTFLAGS="-Cembed-bitcode=yes -Coverflow-checks=yes" cargo build --quiet --release --offline --locked --target-dir "$w" --manifest-path src/node115-funding-read-reset/Cargo.toml
rustc --edition 2024 -C opt-level=3 -C lto=thin -C save-temps -C overflow-checks=yes "$p/../exclusion-descent/check.rs" -L dependency="$w/release/deps" --extern node115_funding_read_reset="$w/release/libnode115_funding_read_reset.rlib" -o "$w/check"
nm -S "$w"/*reset*.o | grep -E 'grow_one|collect_reads'
objdump -dr "$w"/*reset*.o | grep -B1 'GOTPCREL.*grow_one'
