#!/usr/bin/env bash
# build.sh OUT: stage the dex registry harness, add the records of patch.py and build it. Objects end up in OUT/objects.
# Compile only; the program is never started.
set -eu
here=$(cd "$(dirname "$0")" && pwd); root=$(cd "$here/../../.." && pwd); out=$(realpath -m "$1")
test ! -e "$out"
stage=$out/stage/research/work-items                  # the harness patches crates by paths relative to the repository
mkdir -p "$stage/staged" "$out/objects"
ln -s "$root/src" "$out/stage/src"
for d in "$root"/research/work-items/*/; do ln -s "$d" "$stage/$(basename "$d")"; done
cp -R "$root/research/work-items/RE-007-node115-dex-registry-identity-batch-10/harness" "$stage/staged/harness"
python3 "$here/patch.py" "$stage/staged/harness/l/src"
export CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C llvm-args=-import-instr-limit=70"
cargo +1.95.0 build -q --release --offline --locked -j "${JOBS:-4}" --target-dir "$out/target" \
    --manifest-path "$stage/staged/harness/Cargo.toml" 2> "$out/build.log" || { tail -n 20 "$out/build.log"; exit 1; }
mv "$out"/target/release/deps/alt_state_decode_bin*.alt_state_decode.*.rcgu.o.rcgu.o "$out/objects/"
rm -rf "$out/target"
