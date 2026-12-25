# Usage: bash build.sh OUT. Two independent builds of each program, objects under OUT/{first,second}-<program>.
set -eu
p=$(cd "$(dirname "$0")" && pwd); root=$(cd "$p/../../.." && pwd); mkdir -p "$1"; out=$(cd "$1" && pwd)
export RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0

# The state programs are the harness of serde-family-b with the type changes of state.patch, split into 12 or 16 codegen units.
m=$out/state-src
rm -rf "$m"; cp -r "$root/research/work-items/RE-002-node115-serde-family-b/harness" "$m"
patch -s -p1 -d "$m" < "$p/harness/state.patch"
sed -i "s#\"\.\./\.\./\.\./\.\./src/#\"$root/src/#; s#\"\.\./\.\./RE-001#\"$root/research/work-items/RE-001#" "$m/Cargo.toml"

# Nothing is linked: the allocator has no definition.
for run in ${RUNS:-first second}; do for f in ${PROGRAMS:-alert file state12 state16}; do
    case $f in
        state*) dir=$m; bin=family_b_bin; opt="-p family_b_bin --features rmp --config profile.release.package.family_b.codegen-units=${f#state}";;
        *) dir=$p/harness; bin=config_probe; opt="-p config_probe --features $f";;
    esac
    t=$out/$run-target; rm -rf "$out/$run-$f"; mkdir -p "$out/$run-$f"; rm -f "$t"/release/deps/*.o
    cargo +1.95.0 rustc -q -j "${JOBS:-5}" --manifest-path "$dir/Cargo.toml" --offline --locked --release $opt \
        --target-dir "$t" -- -Csave-temps -Clinker=true 2> "$out/$run-$f.log"
    for o in "$t"/release/deps/$bin-*.rcgu.o; do case $o in *no-opt*) ;; *) cp "$o" "$out/$run-$f/";; esac; done
done; done
