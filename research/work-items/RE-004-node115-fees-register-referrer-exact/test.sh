#!/bin/bash
# Behaviour checks of the matching source, then four source changes that must fail. Usage: test.sh [out-dir]
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$p/../../.." && pwd)
out=${1:-$root/work/register-referrer-exact}/tests
rm -rf "$out/source"
mkdir -p "$out/source"
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=8 CARGO_HOME=$out/home
run() {
    cargo +1.95.0 test --release --locked --offline --manifest-path "$1/Cargo.toml" --target-dir "$out/target" --lib \
        2>"$out/stderr" | sed -E 's/; finished in [0-9.]+s$//'
}
run "$p/harness" | grep "^test "
for name in volume length owner period; do
    d=$out/source/$name
    cp -r "$p/harness" "$d"
    sed -i "s@\.\./\.\./\.\./\.\./src/@$root/src/@" "$d/Cargo.toml"
    case $name in
        volume) sed -i 's/< 1_000_000/<= 1_000_000/' "$d/src/register.rs" ;;
        length) sed -i 's/code.len() > 100/code.len() >= 100/' "$d/src/register.rs" ;;
        owner) sed -i 's/other != user/other == user/' "$d/src/register.rs" ;;
        period) sed -i 's/row.period = 0;/row.left = 0;/' "$d/src/register.rs" ;;
    esac
    ! cmp -s "$d/src/register.rs" "$p/harness/src/register.rs"
    if run "$d" >"$out/$name.txt"; then exit 1; fi
    echo "rejected $name: $(grep -c '\.\.\. FAILED$' "$out/$name.txt") tests, $(grep '\.\.\. FAILED' "$out/$name.txt" | tr '\n' ' ')"
done
