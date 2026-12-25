#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
out=${1:?fresh directory under work}
mkdir "$out"
m=research/work-items/RE-010-alt-action-deserializers/harness/Cargo.toml
target=x86_64-unknown-linux-gnu
base=$out/deps
rustc +1.95.0 --version
sha256sum "${m%/*}/Cargo.lock" "$p"/{driver.rs,profile.py}
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 RUSTFLAGS="-C save-temps --remap-path-prefix=$PWD=." \
    cargo +1.95.0 build --jobs 3 --target-dir "$base" --target "$target" --offline --locked \
    --release --manifest-path "$m" -p serde -p serde_json -p tikv-jemallocator > "$out/build.log" 2>&1
d=$base/$target/release/deps
libraries() {
    args=()
    for name in "$@"; do
        lib=("$d"/lib"$name"-*.rlib)
        test "${#lib[@]}" = 1 && test -f "${lib[0]}" || exit 1
        args+=(--extern "$name=${lib[0]}")
    done
}
for mode in compact control; do
    o=$out/$mode
    mkdir "$o"
    flags=(--edition=2021 --target "$target" --remap-path-prefix="$PWD=." --remap-path-prefix="$o=probe"
        -Ldependency="$d" -Ldependency="$base/release/deps" -Copt-level=3 -Coverflow-checks=on --out-dir "$o")
    cp -r src/node-runtime/vendor/serde_json-1.0.154/src "$o/src"
    python3 research/work-items/RE-005-action-compact-25e68b0/profile.py "$o/src/ser.rs"
    python3 "$p/profile.py" "$o/src/ser.rs" "$mode"
    sha256sum "$o"/src/{ser,error}.rs
    libraries serde_core itoa memchr zmij
    rustc +1.95.0 "${flags[@]}" --crate-name serde_json --crate-type lib -Cembed-bitcode=yes \
        "${args[@]}" --cfg 'feature="raw_value"' --cfg 'feature="std"' --cfg 'feature="unbounded_depth"' \
        --cfg 'fast_arithmetic="64"' "$o/src/lib.rs"
    libraries serde tikv_jemallocator
    rustc +1.95.0 -Clto=thin -Csave-temps -Cllvm-args=-threads=3 --crate-name rows "${flags[@]}" \
        "${args[@]}" --extern "serde_json=$o/libserde_json.rlib" "$p/driver.rs" -Ccodegen-units=2
    nm -S -C --radix=d "$o/rows" | grep -E 'collect_seq|asset_field|::digits|::encode_hex'
done
