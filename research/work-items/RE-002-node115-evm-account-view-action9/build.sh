# Usage: bash build.sh OUT. Two independent builds, objects under OUT/{first,second}.
set -eu
p=$(cd "$(dirname "$0")" && pwd); mkdir -p "$1"; out=$(cd "$1" && pwd)
export CARGO_INCREMENTAL=0
for run in first second; do
    rm -rf "$out/$run-target" "$out/$run"; mkdir -p "$out/$run"
    # Nothing is linked: the lookup and the allocator have no definition.
    cargo +1.95.0 rustc -q -j "${JOBS:-5}" --manifest-path "$p/harness/Cargo.toml" --offline --locked --release \
        --target-dir "$out/$run-target" -- -Csave-temps -Clinker=true 2> "$out/$run.log"
    for o in "$out/$run-target"/release/deps/view_probe.*.rcgu.o; do case $o in *no-opt*) ;; *) cp "$o" "$out/$run/";; esac; done
done
