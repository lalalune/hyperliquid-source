#!/bin/bash
# RE-002-node115-serde-family-b/build.sh sets the linker of the host target to `true`, so its build scripts are never linked and
# the build stops. The same sources, flags, features and unit count, with the normal linker.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"; W=$PWD/research/work-items; RB=$PWD/work/rb; rm -rf $RB/serdeb
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4 CARGO_NET_OFFLINE=true CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 build --release --offline --locked --target-dir $RB/serdeb --manifest-path $W/RE-002-node115-serde-family-b/harness/Cargo.toml --features rmp,content >$RB/serdeb.log 2>&1
echo "serdeb exit $?"; find $RB/serdeb -name '*.bc' -delete
# Matched on main during this review.
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked --target-dir $RB/distmain --manifest-path $W/RE-004-node115-fees-distribution/harness/Cargo.toml >$RB/distmain.log 2>&1
echo "distmain exit $?"
