#!/usr/bin/env bash
# Run at repository root. Only the reconstructed Rust probe executes.
set -euo pipefail
root=$PWD
packet=$(cd "$(dirname "$0")" && pwd)
prior=research/work-items/RE-009-i3910-archive-scan
point=research/work-items/RE-009-node115-point-reader-shape
mkdir "${1:?supply a fresh work directory}"
out=$(cd "$1" && pwd)
tree=$out/tree
mkdir -p "$tree/src/node115-db" "$tree/$prior"

# Keep relative path dependencies and the prior probe's crate boundary.
# Patch only private copies of the two crates under test.
for entry in "$root"/src/*; do
    if [[ ${entry##*/} != node115-db ]]; then ln -s "$entry" "$tree/src/"; fi
done
for entry in "$root"/src/node115-db/*; do
    if [[ ${entry##*/} != archive-block ]]; then ln -s "$entry" "$tree/src/node115-db/"; fi
done
mkdir "$tree/src/node115-db/archive-block"
cp -r src/node115-db/archive-block/{Cargo.toml,Cargo.lock,*.rs,tests} "$tree/src/node115-db/archive-block/"
cp "$prior"/{Cargo.toml,Cargo.lock,probe.rs} "$tree/$prior/"
patch --batch --fuzz=0 -d "$tree" -p1 < "$point/point-match.patch"
patch --batch --fuzz=0 -d "$tree" -p1 < "$packet/scan.patch"
cp "$packet/scan.rs" "$tree/src/node115-db/archive-block/"

unset ROCKSDB_LIB_DIR SNAPPY_LIB_DIR ROCKSDB_STATIC SNAPPY_STATIC CARGO_ENCODED_RUSTFLAGS
export RUSTFLAGS="-C save-temps"
export CARGO_TARGET_DIR="$out/target"
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2}
(
    cd "$tree"
    cargo +1.95.0 build --offline --locked --release --manifest-path "$prior/Cargo.toml" \
        --config profile.release.package.node115-archive-block.codegen-units=32
) >"$out/build.log" 2>&1 || { tail -40 "$out/build.log" >&2; exit 1; }
"$out/target/release/archive-scan" "$out/home" > "$out/rust.tsv"
cmp "$out/rust.tsv" "$prior/rust-scan.tsv"
sha256sum "$out/rust.tsv"
python3 -B "$packet/census.py" --deps "$out/target/release/deps"
python3 -B "$packet/replay.py"
