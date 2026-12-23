#!/bin/bash
# build.sh OUT: two offline ThinLTO builds of the harness (MessagePack + serde Content readers, 16 codegen units):
#   OUT/a  features rmp,content               (TokenInfo readers)
#   OUT/b  features rmp,content,state_margin  (PerpMeta readers with the state-form MarginTable rows)
# Objects are compared before linking; only the bin crate gets linker=true, so build scripts still link.
# Prints the two object directories, comma-joined, for census.py --write / --verify.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd); out=$1; t=x86_64-unknown-linux-gnu
for b in a:rmp,content b:rmp,content,state_margin; do
    CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$out/${b%%:*} CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16         CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"         cargo +1.95.0 rustc -q --release --offline --locked --target $t --manifest-path "$p/harness/Cargo.toml"         -p family_b_bin --features "${b#*:}" -- -C linker=true
done
echo "$out/a/$t/release/deps,$out/b/$t/release/deps"
