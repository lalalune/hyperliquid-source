#!/usr/bin/env bash
# RE-001 #3906 / RE-002 #11364. Static builds only.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
p=research/work-items
b=$p/RE-001-node115-foundation
packet=$p/RE-002-i11364-unwind-sweep-foundation-monitor
mkdir -p work
root=$(mktemp -d "$PWD/work/monitor.XXXXXXXX")
out=$(mktemp -d "${TMPDIR:-/tmp}/monitor.XXXXXXXX")
echo "$root"
echo "$out"
for name in supervision disk registration; do
    CARGO_INCREMENTAL=0 cargo +1.95.0 build -j4 --release --locked --offline \
        --manifest-path "$b-$name/Cargo.toml" --target-dir "$root/$name"
done
# The production driver predates WatchedPath::as_target. Resolve the path
# using the same base module as the integrated crate.
sed -e "s|../../../src/|$PWD/src/|g" \
    -e "2i #[path = \"$PWD/src/node115-base/src/fod_age.rs\"] mod fod_age;" \
    "$b-production/driver.rs" >"$root/driver.rs"
sed -e 's/edition=2021/edition=2024/' -e "s|\"\$p/driver.rs\"|\"$root/driver.rs\"|" \
    "$b-production/build.sh" >"$root/production.sh"
sed 's/codegen-units=16/codegen-units=5/' "$b-disk/build.sh" >"$root/disk.sh"
deps="$root/registration/release/deps"
bash "$root/production.sh" "$out/production" "$deps" "$root/supervision/release/deps"
bash "$root/disk.sh" "$out/disk" "$deps" "$root/disk/release/deps"
model=$p/RE-001-i3906-dec25-production-watched/harness
d=$out/watch
mkdir "$d"
flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0 --out-dir "$d")
rustc +1.95.0 "${flags[@]}" --crate-type=rlib --crate-name=jem_shim -Ccodegen-units=16 "$model/jem_shim.rs"
rustc +1.95.0 "${flags[@]}" --crate-type=rlib --crate-name=watch -Ccodegen-units=3 -Cincremental="$d/inc" "$model/watch.rs"
rustc +1.95.0 "${flags[@]}" --crate-type=bin --crate-name=app -Clto=thin -Csave-temps \
    -Clink-arg=-Wl,--unresolved-symbols=ignore-all -L "$d" --extern jem_shim="$d/libjem_shim.rlib" \
    --extern watch="$d/libwatch.rlib" "$model/main.rs"
python3 -B "$packet/replay.py" --objects "$out" "$@"
