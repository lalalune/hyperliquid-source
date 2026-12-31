#!/usr/bin/env bash
set -euo pipefail
out=$(realpath "$1")
packet=$(realpath "$(dirname "$0")")
probe="$out/research/work-items/entry/harness"
mkdir -p "$probe"
ln -s "$PWD/src" "$out/src"
cp -R research/work-items/RE-001-node115-request-entry-registration/harness/{Cargo.toml,Cargo.lock,entry,host,src} "$probe/"
cp "$packet"/{main.rs,tests.rs} src/node115-consensus/src/voting/request/state.rs "$probe/src/"
cp "$packet/host.rs" "$probe/host/src/lib.rs"
cp src/node115-base/src/cadence.rs "$probe/host/src/"
# The existing registration probe keeps or_insert_with out of line.
# The full hybrid map needs edition 2024 for its let chain.
sed -i 's/edition = "2021"/edition = "2024"/' "$probe"/{host,entry}/Cargo.toml
sed '/^    #\[inline\]$/ {N;s/inline\]\n    pub fn or_insert_with/inline(never)]\n    pub fn or_insert_with/;}' \
    src/node115-base/src/l1_map.rs >"$probe/entry/src/lib.rs"
cd "$probe"
export CARGO_TARGET_DIR="$out/target"
common=(--offline --locked -j2 --target x86_64-unknown-linux-gnu)
RUSTFLAGS='-Csave-temps -Clinker=true' cargo +1.95.0 build --release "${common[@]}"
cargo +1.95.0 test "${common[@]}" --bin request_entry tests::
