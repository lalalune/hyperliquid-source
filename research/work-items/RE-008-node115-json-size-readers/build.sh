#!/usr/bin/env bash
# build.sh OUT: stage the vendored-p05 JSON harness with the records of the SpotMeta and order-core packets, apply patch.py
# and build it with and without feature `second`. Objects end up in OUT/second and OUT/plain. Compile only.
set -eu
here=$(cd "$(dirname "$0")" && pwd); root=$(cd "$here/../../.." && pwd); out=$(realpath -m "$1")
test ! -e "$out"
items=$root/research/work-items
stage=$out/stage/research/work-items                  # the harness patches crates by paths relative to the repository
mkdir -p "$stage/staged"
ln -s "$root/src" "$out/stage/src"
ln -s "$items/RE-001-node115-alt-indexmap-dupkey-visitors" "$stage/"
cp -R "$items/RE-001-node115-vendored-p05-json-access/harness" "$stage/staged/harness"
python3 "$items/RE-008-node115-json-spot-outcome/patch.py" "$stage/staged/harness/l/src"
python3 "$items/RE-008-node115-json-order-core/patch.py" "$stage/staged/harness/l/src"
python3 "$here/patch.py" "$stage/staged/harness/l/src"
export CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
for set in second:second plain:default; do
    dir=$out/${set%:*}; mkdir -p "$dir"
    cargo +1.95.0 build -q --release --offline --locked -j "${JOBS:-4}" --features "${set#*:}" --target-dir "$out/target" \
        --manifest-path "$stage/staged/harness/Cargo.toml" 2> "$dir/build.log" || { tail -n 20 "$dir/build.log"; exit 1; }
    mv "$out"/target/release/deps/*.rcgu.o.rcgu.o "$dir/"
    rm -rf "$out/target"
done
