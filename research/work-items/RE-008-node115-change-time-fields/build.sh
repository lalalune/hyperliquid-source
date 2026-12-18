#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
base=research/work-items/RE-008-node115-serde-json-newtype-variant/harness
tmp=$(mktemp -d "$PWD/work/change-time.XXXXXXXX")
echo "593510f335dcea5e23010a2d55f0e35d2aec920b168cc2566dcddbe56d3b9cb0  $base/cons/src/lib.rs
0dc8b50594b4880547355f8d6cc2c6a26e2b527b2627e1d05f57fb99c925f436  $base/Cargo.lock" | sha256sum --check --quiet
rustc +1.95.0 -Vv
CARGO_TARGET_DIR="$tmp/target" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=8 cargo +1.95.0 build \
    --manifest-path "$base/Cargo.toml" --offline --locked --release -j4
deps=$tmp/target/release/deps
args=(--edition=2021 -Coverflow-checks=yes -Crelocation-model=pie -Cllvm-args=-threads=2
      -Ccodegen-units=8 -Ldependency="$deps")
for name in serde_json serde impl_serde chrono tikv_jemallocator; do
    files=("$deps"/lib$name-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$name=$files")
done
for mode in first second helpers bare; do
    out=$tmp/$mode
    mkdir "$out"
    opt=2
    if [[ $mode == helpers ]]; then opt=3; fi
    cat "$base/cons/src/lib.rs" "$here/reason.rs" >"$out/lib.rs"
    if [[ $mode != bare ]]; then
        sed -i 's/time: NaiveDateTime/time: Stamp/g' "$out/lib.rs"
    fi
    rustc +1.95.0 "${args[@]}" --crate-name=cons --crate-type=rlib -Copt-level=$opt \
        -o "$out/libcons.rlib" "$out/lib.rs"
    rustc +1.95.0 "${args[@]}" --extern "cons=$out/libcons.rlib" --crate-name=outer \
        --crate-type=bin -Copt-level=3 -Clto=thin -Csave-temps --emit=link --out-dir="$out" "$here/main.rs"
done
python3 -B "$here/census.py" "$tmp" "$@"
