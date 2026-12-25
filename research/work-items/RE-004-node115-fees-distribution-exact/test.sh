#!/bin/bash
# Behaviour of the matching source against interpreted node code, then three source changes that must fail.
# Usage: test.sh [out-dir]
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$p/../../.." && pwd)
out=${1:-$root/work/distribution-exact}/tests
rm -rf "$out/source"
mkdir -p "$out/source"
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4 CARGO_HOME=$out/home
example() {
    cargo +1.95.0 build --release --locked --offline --config 'profile.release.lto="off"' -p fees --example replay \
        --manifest-path "$1/Cargo.toml" --target-dir "$out/$2" 2>"$out/$2.log"
}
example "$p/harness" main
python3 -B "$p/replay.py" "$out/main/release/examples/replay"
for name in total limit order; do
    d=$out/source/$name
    cp -r "$p/harness" "$d"
    sed -i "s@\.\./\.\./\.\./\.\./src/@$root/src/@" "$d/Cargo.toml"
    case $name in
        total) f=fees/src/lib.rs; sed -i 's/total.scale(/left.scale(/' "$d/$f" ;;
        limit) f=l1/src/qtys/mod.rs; sed -i 's/fraction <= 1.01/fraction < 1.01/' "$d/$f" ;;
        order) f=fees/src/lib.rs; sed -i 's/net -= fee.trial;/net += fee.trial;/' "$d/$f" ;;
    esac
    ! cmp -s "$d/$f" "$p/harness/$f"
    example "$d" "$name"
    if python3 -B "$p/replay.py" "$out/$name/release/examples/replay" >"$out/$name.txt"; then exit 1; fi
    echo "rejected $name: $(tail -1 "$out/$name.txt")"
done
