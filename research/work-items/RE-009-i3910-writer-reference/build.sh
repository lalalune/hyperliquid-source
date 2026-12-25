#!/usr/bin/env bash
# Compile only. Never start a generated executable or the captured node.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
x=research/work-items
archive="$x/RE-009-i3910-archive-cross"
test -f "$archive/link.sh"
mkdir "${1:?fresh work directory}"
w=$(cd "$1" && pwd)
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
export PYTHONDONTWRITEBYTECODE=1 CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0
export RUSTUP_TOOLCHAIN=1.95.0 RAYON_NUM_THREADS=1
rustc -Vv
cargo -V
ar --version | sed -n '1p'
python3 -V
if [[ -n "${2:-}" ]]; then
    deps=$(cd "$2" && pwd)
else
    deps="$w/deps-build"
    # The archive probe already fixes both locked, offline dependency builds.
    # Stop at its case loop to avoid compiling the unrelated archive controls.
    test "$(grep -c '^while read -r name args;' "$archive/build.sh")" = 1
    bash -c "$(sed '/^while read -r name args;/,$d' "$archive/build.sh")" "$archive/build.sh" "$deps"
fi
bash "$p/lookup.sh" "$deps" "$w/lookup-12" 12
bash "$p/clock.sh" "$deps" "$w/clock16" 16
python3 -B "$p/forward.py" "$deps" "$w/local-32" "$w/clock16" library 32 local
export ROUTER_TARGET="$w/router-target"
function build_router_variant {
    bash "$p/router.sh" "$w/router-build" "$2"
    mv "$w/router-build" "$w/$1"
}
build_router_variant stream stream
if [[ "${WRITER_CONTROLS:-0}" = 1 ]]; then
    build_router_variant current journal
    build_router_variant pending pending
    bash "$p/lookup.sh" "$deps" "$w/lk" 16
    python3 -B "$p/forward.py" "$deps" "$w/local-24" "$w/clock16" library 24 local
    python3 -B "$p/forward.py" "$deps" "$w/forward-unified" "$w/clock16" library 32 unified
fi
