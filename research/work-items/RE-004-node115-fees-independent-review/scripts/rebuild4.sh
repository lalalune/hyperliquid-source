#!/bin/bash
# RE-004-node115-fees-solvency-leaf names crates that are not vendored next to it. Built in a copy with the vendored crates of
# src/node115-risk-spot-keyed-refresh (rayon 1.10.0) and src/net-utils (rayon-core 1.12.1) as the crate source and without its lock file.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"; RB=$PWD/work/rb; V=$RB/vend; C=$RB/solvleaf-src
rm -rf $C $V $RB/solvleaf; mkdir -p $V; cp -r src/node115-risk-spot-keyed-refresh/vendor/* $V/; cp -r --update=none src/net-utils/vendor/* src/node115-consensus/vendor/shlex-2.0.1 $V/
for d in $V/*/; do [ -f $d/.cargo-checksum.json ] || echo '{"files":{}}' >$d/.cargo-checksum.json; done
 cp -r research/work-items/RE-004-node115-fees-solvency-leaf/harness $C; rm -f $C/Cargo.lock
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4 CARGO_NET_OFFLINE=true CARGO_PROFILE_RELEASE_CODEGEN_UNITS=8
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --target-dir $RB/solvleaf --manifest-path $C/Cargo.toml \
  --config 'source.crates-io.replace-with="v"' --config "source.v.directory=\"$V\"" >$RB/solvleaf.log 2>&1
echo "solvleaf exit $?"; tail -5 $RB/solvleaf.log | cut -c1-300; grep -A1 'name = "rayon' $C/Cargo.lock
