#!/usr/bin/env bash
set -euo pipefail
out=${1:?fresh output directory in work}
src=$(dirname "$0")/driver.rs
mkdir "$out"
m=research/work-items/RE-010-alt-action-deserializers/harness/Cargo.toml
target=x86_64-unknown-linux-gnu
rustc +1.95.0 --version
sha256sum "${m%/*}/Cargo.lock" "$src"
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 RUSTFLAGS="-C save-temps --remap-path-prefix=$PWD=." \
  cargo +1.95.0 build --jobs 4 --target-dir "$out/deps" --target "$target" --offline --locked \
  --release --manifest-path "$m" -p serde -p serde_json -p rmp -p rmp-serde -p tikv-jemallocator > "$out/build.log" 2>&1
d="$out/deps/$target/release/deps"
base=$out/deps
types=src/node115-alt-trading-action-serialize/src/types.rs
sed -n '194,257p' "$types" > "$out/types.rs"
cp "$src" "$out/"
sha256sum "$out/types.rs"
for mode in owned borrowed; do
    o="$out/$mode"
    mkdir "$o"
    args=(--edition=2021 --target "$target" --remap-path-prefix="$PWD=." --remap-path-prefix="$out=probe"
          -Ldependency="$d" -Ldependency="$base/release/deps" -Copt-level=3 -Coverflow-checks=on --out-dir "$o")
    for name in serde rmp num_traits byteorder tikv_jemallocator; do
        libs=("$d"/lib"$name"-*.rlib)
        test "${#libs[@]}" = 1 && test -f "${libs[0]}"
        args+=(--extern "$name=${libs[0]}")
    done
    if [[ $mode == owned ]]; then
        libs=("$d"/librmp_serde-*.rlib)
        test "${#libs[@]}" = 1
        args+=(-Ccodegen-units=16 --extern "rmp_serde=${libs[0]}")
    else
        cp -r src/node-runtime/vendor/rmp-serde-1.3.0/{README.md,src} "$o/"
        sed -i '692i\    #[inline(never)]
751i\    #[inline(never)]' "$o/src/encode.rs"
        args+=(-Ccodegen-units=12)
        rustc +1.95.0 "${args[@]}" --crate-name rmp_serde --crate-type rlib "$o/src/lib.rs" 2>"$o/lib.log"
        args+=(--extern "rmp_serde=$o/librmp_serde.rlib" --cfg borrowed -Cllvm-args=-inline-threshold=150)
    fi
    rustc +1.95.0 -Clto=thin -Csave-temps -Cllvm-args=-threads=3 --crate-name order "${args[@]}" "$out/driver.rs"
done
