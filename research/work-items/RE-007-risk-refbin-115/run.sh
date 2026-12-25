#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
mkdir -p work
out=$(mktemp -d "${REFBIN_WORK:-work}/refbin.XXXXXXXX")
echo "RE-007 #3916, node #115, static comparison and synthetic source tests"
echo "bash research/work-items/RE-007-risk-refbin-115/run.sh"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
sha256sum src/node115-risk-question-rmp/{Cargo.toml,Cargo.lock} src/node115-base/src/l1_map.rs "$p/oracle.rs"
# The compiler's Location diagnostic at VA 0x649cef8 names this vendor path.
export RUSTFLAGS="--remap-path-prefix=$PWD=. --remap-path-prefix=$PWD/src/node-runtime/vendor/serde_core-1.0.229=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_core"
for build in a b; do
    mkdir "$out/$build"
    d="$out/deps-$build"
    cargo +1.95.0 build --manifest-path src/node115-risk-question-rmp/Cargo.toml \
        --offline --locked --release --target-dir "$d" -j1 >"$out/cargo-$build.log" 2>&1 ||
        { tail -n 20 "$out/cargo-$build.log" >&2; exit 1; }
    d="$d/release/deps"
    args=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=4 -Ldependency="$d")
    for dep in serde rmp_serde tikv_jemallocator; do
        files=("$d"/lib"$dep"-*.rlib)
        test "${#files[@]}" = 1
        args+=(--extern "$dep=${files[0]}")
    done
    rustc +1.95.0 "${args[@]}" -Clto=thin -Csave-temps --out-dir "$out/$build" "$p/oracle.rs"
    echo "build $build offline release dependencies and four-unit ThinLTO visitor complete"
done
mkdir "$out/drop"
rustc +1.95.0 "${args[@]}" --cfg drop_only -Clto=thin -Csave-temps --out-dir "$out/drop" "$p/oracle.rs"
rustc +1.95.0 "${args[@]}" --test "$p/oracle.rs" -o "$out/tests"
"$out/tests" --test-threads=1 | sed 's/; finished in .*//'
python3 -B "$p/verify_refbin.py" "$out" "$@"
