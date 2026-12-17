#!/usr/bin/env bash
set -euo pipefail
out=${1:?supply a fresh directory under work}
here=$(cd "$(dirname "$0")" && pwd)
test ! -e "$out"
export CARGO_NET_OFFLINE=true
cargo +1.95.0 rustc --release --offline --locked -j2 --target-dir "$out" \
    --manifest-path "$here/Cargo.toml" --bin formatter -- -C save-temps
