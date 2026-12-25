# Usage: bash build.sh OUT. Two independent builds, objects under OUT/{first,second}.
set -eu
p=$(cd "$(dirname "$0")" && pwd); mkdir -p "$1"; out=$(cd "$1" && pwd)
export RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0
# Nothing is linked: the allocator has no definition.
for run in ${RUNS:-first second}; do
    t=$out/$run-target; rm -rf "$t" "$out/$run"; mkdir -p "$out/$run"
    cargo +1.95.0 rustc -q -j "${JOBS:-5}" --manifest-path "$p/harness/Cargo.toml" --offline --locked --release \
        --target-dir "$t" -- -Csave-temps -Clinker=true 2> "$out/$run.log"
    for o in "$t"/release/deps/overlay_probe-*.rcgu.o; do
        if [ "$(head -c4 "$o" | tail -c3)" = ELF ]; then cp "$o" "$out/$run/"; fi
    done
done
