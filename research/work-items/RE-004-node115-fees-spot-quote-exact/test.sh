#!/bin/bash
# Behaviour checks of the matching source, then three source changes that must fail. Usage: test.sh [out-dir]
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$p/../../.." && pwd)
out=${1:-$root/work/spot-quote-exact}/tests
rm -rf "$out/source"
mkdir -p "$out/source"
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=8 CARGO_HOME=$out/home
run() {
    cargo +1.95.0 test --release --locked --offline --manifest-path "$1/Cargo.toml" --target-dir "$out/target" -p fees \
        2>"$out/stderr" | sed -E 's/; finished in [0-9.]+s$//'
}
run "$p/harness" | grep "^test "
for name in divisor reward lane previous; do
    d=$out/source/$name
    cp -r "$p/harness" "$d"
    sed -i "s@\.\./\.\./\.\./\.\./src/@$root/src/@" "$d/Cargo.toml"
    sed -i "s@\"\(.*\)RE-004-fees-spot-quote@\"$root/research/work-items/RE-004-fees-spot-quote@" "$d/fees/src/checks.rs"
    case $name in
        divisor) sed -i 's@/ 100_000\.@/ 10_000.@' "$d/fees/src/quote.rs" ;;
        reward) sed -i 's/if reward > 0 {/if reward >= 0 {/' "$d/fees/src/quote.rs" ;;
        previous) sed -i 's/let (second, first) = if settle {/let (second, first) = if !settle {/' "$d/fees/src/quote.rs" ;;
        lane) sed -i 's/if req.cross {/if !req.cross {/' "$d/fees/src/quote.rs" ;;
    esac
    ! cmp -s "$d/fees/src/quote.rs" "$p/harness/fees/src/quote.rs"
    if run "$d" >"$out/$name.txt"; then exit 1; fi
    echo "rejected $name: $(grep -c 'FAILED$' "$out/$name.txt") lines, $(grep '\.\.\. FAILED' "$out/$name.txt" | tr '\n' ' ')"
done
