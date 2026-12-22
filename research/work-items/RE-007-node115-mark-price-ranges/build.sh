#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
here=$(realpath "$(dirname "$0")")
cd "$here/../../.."
rustc +1.95.0 -Vv
[[ $(rustc +1.95.0 -vV | grep '^host:') == 'host: x86_64-unknown-linux-gnu' ]]
mkdir -p work
d=$(mktemp -d "$PWD/work/mark-ranges.XXXXXXXX")
trap 'rm -rf -- "$d"' EXIT
export CARGO_HOME="$d/home" CARGO_TARGET_DIR="$d/target" CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0
mkdir -p "$CARGO_HOME"
flags=(--manifest-path src/node115-risk-mark-clear/Cargo.toml --offline --locked --release --example mark_ranges)
cargo +1.95.0 rustc "${flags[@]}" -q -- --emit=obj,link
cargo +1.95.0 test "${flags[@]}" -q
examples="$CARGO_TARGET_DIR/release/examples"
python3 -B "$here/compare.py" --object "$examples"/mark_ranges-*.o --linked "$examples/mark_ranges" "$@"
