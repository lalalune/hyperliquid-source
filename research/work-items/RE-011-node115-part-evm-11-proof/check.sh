#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-011-node115-part-evm-11-proof
s=src/node115-sstore-journaled
echo "bash $p/check.sh"
python3 -V
rustc +1.95.0 -V
cargo +1.95.0 -V
python3 "$p/verify.py"
sha256sum "$s"/{lib.rs,tests/checkpoint.rs}
tmp=$(mktemp -d work/evm11.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
run_tests() {
    echo "cargo +1.95.0 test -j2 --offline --locked --manifest-path $s/Cargo.toml${1:+ $*}"
    cargo +1.95.0 test -j2 --offline --locked --manifest-path "$s/Cargo.toml" "$@" >"$tmp/log" 2>&1 || { cat "$tmp/log"; exit 1; }
    grep -E '^test (retained_revert|stop_or_fault|result:)' "$tmp/log" | sed 's/; finished in .*//'
}
run_tests
run_tests --release
mkdir "$tmp/tests"
cp "$s"/Cargo.{lock,toml} "$tmp/"
cp "$s"/tests/checkpoint.{rs,txt} "$tmp/tests/"
sed '/if matches!(entry, Entry::ReplayStop)/,+1s/break;/continue;/' "$s/lib.rs" >"$tmp/lib.rs"
echo 'Rust mutation: continue past tag 12'
if cargo +1.95.0 test -j2 --offline --locked --manifest-path "$tmp/Cargo.toml" --test checkpoint -- --test-threads=1 >"$tmp/mut" 2>&1; then
    echo "mutation escaped"
    exit 1
fi
grep '^test result: FAILED. 0 passed; 2 failed;' "$tmp/mut" | sed 's/; finished in .*//'
grep -E '^test [a-z_]+ .* FAILED|^  left:|^ right:' "$tmp/mut"
