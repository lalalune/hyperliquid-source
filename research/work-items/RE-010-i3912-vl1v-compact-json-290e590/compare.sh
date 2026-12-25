#!/bin/bash
set -eu
p=$(dirname "$0")
out=$1
test ! -e "$out"
h=research/work-items/RE-010-i3912-direct-action-serializers/harness
CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=${2:-16} cargo +1.95.0 build --release --offline --locked --bin containers --manifest-path "$h/Cargo.toml" --target-dir "$out"
python3 "$p/verify.py" --compare "$out/release/containers"
