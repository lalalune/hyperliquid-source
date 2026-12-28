#!/usr/bin/env bash
# Build the two counter objects and an independent local behavioral test.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
cd "$(git rev-parse --show-toplevel)"
out=$(realpath -m "${1:?pass a fresh output directory}")
mkdir "$out"
export CARGO_INCREMENTAL=0
base=src/node115-base/Cargo.toml
rate=research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml
cargo +1.95.0 build --locked --offline --release --lib --manifest-path "$rate" --target-dir "$out/rate"
CARGO_PROFILE_RELEASE_LTO=thin cargo +1.95.0 build --locked --offline --release --lib \
    --manifest-path "$base" --target-dir "$out/base"
CARGO_PROFILE_RELEASE_LTO=thin cargo +1.95.0 build --locked --offline --release --lib \
    --manifest-path "$base" --features tokio-supervision --target-dir "$out/control"
d=$out/rate/release/deps
h=$out/base/release/deps
one_lib() {
    local paths=("$1"/lib"$2"-*.rlib)
    [[ ${#paths[@]} == 1 && -f ${paths[0]} ]] || exit 1
    printf '%s' "${paths[0]}"
}
args=(+1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=1
      -L "dependency=$d" -L "dependency=$h"
      --extern "parking_lot=$(one_lib "$d" parking_lot)"
      --extern "node115_base=$(one_lib "$h" node115_base)"
      --extern "chrono=$(one_lib "$h" chrono)" "$packet/counter.rs")
for version in 2.1.0 2.1.1; do
    folder=$d
    if [[ $version == 2.1.1 ]]; then folder=$out/control/release/deps; fi
    rustc "${args[@]}" --extern "rustc_hash=$(one_lib "$folder" rustc_hash)" \
        --crate-name driver --crate-type rlib --emit=obj -o "$out/$version.o"
done
rustc "${args[@]}" --extern "rustc_hash=$(one_lib "$d" rustc_hash)" --test -o "$out/checks"
"$out/checks" --test-threads=1
