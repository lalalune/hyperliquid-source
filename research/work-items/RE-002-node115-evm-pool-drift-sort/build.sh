#!/usr/bin/env bash
# build.sh WORKDIR QUEUE : compile sort.rs of the trim packet with drivers.rs, 3 units, ThinLTO. Nothing is run.
# QUEUE is a crate build of RE-001-node115-evm-pool-queue/build.sh (work/evm-pool-queue/first or second).
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
sha256sum -c --quiet "$p/inputs.sha256"
w=$1; q=$2; deps=$q/target/release/deps; evm=$q/target/evm/release/deps
mkdir -p "$w/src" "$w/sort3"
cat research/work-items/RE-001-node115-evm-pool-trim-order/sort.rs "$p/harness/drivers.rs" > "$w/src/sort.rs"
echo '#[unsafe(no_mangle)] pub fn run(rows: &mut [sort::Row], base: u64) { sort::trim(rows, base) }' > "$w/src/probe.rs"
c() {
    rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Cllvm-args=-threads=2 \
        --remap-path-prefix="$w/src=probe" --out-dir "$w/src" -L dependency="$q" -L dependency="$deps" -L dependency="$evm" \
        --extern order="$q/liborder.rlib" --extern chrono="$(echo "$deps"/libchrono-*.rlib)" "$@"
}
c --crate-type=rlib -Cembed-bitcode=yes -Ccodegen-units=3 "$w/src/sort.rs"
c --crate-type=cdylib -Clto=thin -Clinker=true -Csave-temps -Ccodegen-units=16 --extern sort="$w/src/libsort.rlib" \
    --crate-name tip "$w/src/probe.rs"
cp "$w"/src/tip.sort*.rcgu.o "$w/sort3/"
