#!/usr/bin/env bash
# Offline Rust #115 comparison and synthetic tests. Only the test executable runs.
set -euo pipefail
p=research/work-items/RE-007-risk-split-115
mkdir -p "${W:-work}"
d=$(mktemp -d "${W:-work}"/spot-split.XXXXXXXX)
trap 'rm -rf "$d"' EXIT
export CARGO_BUILD_JOBS=1
manifest=src/node115-risk-question-rmp/Cargo.toml
echo "RE-007 #3916 node #115 Linux x86-64"
echo "bash $p/run.sh"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 --version
sha256sum "$p"/{split,cases}.rs "$manifest" src/node115-risk-question-rmp/Cargo.lock \
    src/exchange/tests/data/begin_block_{new_day,user_windows}_115.tsv
# The locked allocator is the only dependency requested from this manifest.
cache=${SPLIT_CACHE:-"$d/deps"}
cargo +1.95.0 build --manifest-path "$manifest" -p tikv-jemallocator \
    --locked --offline --release -j1 --target-dir "$cache" >"$d/cargo.log" 2>&1 || {
        cat "$d/cargo.log" >&2
        exit 1
    }
dep="$cache/release/deps"
lib=("$dep"/libtikv_jemallocator-*.rlib)
test "${#lib[@]}" -eq 1
echo "allocator $(basename "${lib[0]}")"
args=(+1.95.0 --edition=2024 -O -Coverflow-checks=yes --target=x86_64-unknown-linux-gnu)
rustc "${args[@]}" --test "$p/split.rs" -o "$d/tests"
"$d/tests" --test-threads=1 | sed -E 's/; finished in [0-9.]+s$//'
echo 'recorded cutoff fixtures 141 user_windows + 98 new_day, ring bounds 456, tree sizes 64'
python3 -B "$p/verify.py" "$d" "${lib[0]}" "$@"
