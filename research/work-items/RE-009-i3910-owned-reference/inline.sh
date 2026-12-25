#!/usr/bin/env bash
# Additional rejected inlining experiments. Call after build.sh with the same directory.
set -euo pipefail
export REPO="$PWD" PYTHONDONTWRITEBYTECODE=1 CARGO_NET_OFFLINE=true RUSTUP_TOOLCHAIN=1.95.0
cd "${1:?build directory}"
export TMPDIR="$PWD"
run_open() {
    local name=$1 units=$2
    shift 2
    bash open.sh "$name" "$units" evm home method "$@"
    nm -S "$name/core_open" |grep -E 'Error.*31937|10dying_next17h4bb' |head -3|cut -c1-124 || :
    python3 -B review.py "open=$name"
}
for dep in cf full; do
    if [[ "$dep" == cf ]]; then bash force.sh fcf cf; else bash force.sh ffull cf internal; fi
    export OPEN_DEPS="f$dep"
    for opt in lean dedicated normal; do run_open "$dep-$opt" 2 "$opt"; done
done
for n in 3 4 8 16; do run_open "full$n" "$n"; done
