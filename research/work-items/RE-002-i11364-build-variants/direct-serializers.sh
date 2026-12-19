#!/bin/bash
# Builds of RE-010-i3912-direct-action-serializers' harness for verify.py --build: OUT/units-N[-inline-maps].
# That packet records no build settings. Its crate is RE-010-alt-action-serializers' crate, so this follows that
# packet's rebuild.py: built through the fixed path /tmp/node115-re010-action-serializers (Cargo hashes the absolute
# path of path dependencies into crate names, and rustc orders codegen units by name), RUSTFLAGS='-C save-temps', no
# --target (the packet's extract reads <target>/release/deps). The four settings are the smallest set of a sweep over
# 1-32 units and inline-maps at 2-16 that together bind all 104 windows (README).
set -u
OUT=$(realpath -m "${1:?output directory}")
FIXED=/tmp/node115-re010-action-serializers
ROOT=$(git rev-parse --show-toplevel)
ln -sT "$ROOT" "$FIXED" || { echo "$FIXED exists: another build is using it" >&2; exit 3; }
trap 'rm -f "$FIXED"' EXIT
run() {
  local units=${1%%:*} feat=; [[ $1 == *:* ]] && feat=${1#*:}
  local dir=$OUT/units-$units${feat:+-$feat}
  mkdir -p "$dir"
  RUSTFLAGS='-C save-temps' CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$dir CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$units \
    cargo +1.95.0 build -q --release --offline --locked --bins ${feat:+--features $feat} \
    --manifest-path "$FIXED/research/work-items/RE-010-i3912-direct-action-serializers/harness/Cargo.toml" || return 1
  rm -rf "$dir/release/build" "$dir/release/incremental"
}
status=0
pids=()
for v in 5 4 2 6:inline-maps; do run "$v" & pids+=($!); done
for p in "${pids[@]}"; do wait "$p" || status=1; done
exit $status
