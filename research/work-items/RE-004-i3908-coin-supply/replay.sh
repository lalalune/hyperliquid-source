#!/usr/bin/env bash
# Two clean offline builds of the harness with an empty CARGO_HOME, compared with node #115, plus unit
# tests. --generate writes the records.
set -euo pipefail
root=$(git rev-parse --show-toplevel)
cd "$root"
p=research/work-items/RE-004-i3908-coin-supply
mkdir -p work
out=$(mktemp -d "$root/work/coinsupply.XXXXXXXX")
trap 'rm -rf "$out"' EXIT
rustc +1.95.0 -V
(cd "$p" && sha256sum harness/Cargo.lock harness/bin/src/*.rs harness/l1/src/*.rs harness/l1/src/qtys/*.rs)
run() { # DIR RUSTFLAGS CARGO-ARGS..: the release builds stop before the link, whose allocator symbols are undefined
    mkdir "$out/$1" "$out/$1-home"
    CARGO_HOME="$out/$1-home" CARGO_TARGET_DIR="$out/$1" CARGO_INCREMENTAL=0 RUSTFLAGS="$2" \
        cargo +1.95.0 "${@:3}" --manifest-path "$p/harness/Cargo.toml" --offline --locked --quiet
}
run first "-C save-temps -C linker=true" build --release --target x86_64-unknown-linux-gnu & a=$!
run second "-C save-temps -C linker=true" build --release --target x86_64-unknown-linux-gnu & b=$!
run t "" test -p l1 2>&1 | sed 's/finished in .*/finished/' & t=$!
wait $a; wait $b; wait $t
python3 "$p/census.py" --build "$out/first" "$@"
python3 "$p/census.py" --build "$out/second"
