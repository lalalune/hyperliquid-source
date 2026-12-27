#!/usr/bin/env bash
# RE-011 #3918. The only executable under test contains the independent model.
set -euo pipefail
pkg=$(dirname "$(realpath "$0")")
out=$(realpath -m "$1")
mkdir "$out"
items=$PWD/research/work-items
h=$out/harness
cp -R "$items/RE-011-node115-evm-json-readers/harness" "$h"
vendor=$PWD/src/global-constants/vendor/serde_json-1.0.152
sed -i "s#\.\./\.\./\.\./\.\./\.\./src/#$PWD/src/#g; s#\.\./\.\./\.\./\.\./#$PWD/#g
        s#src/node-runtime/vendor/serde_json-1.0.154#src/global-constants/vendor/serde_json-1.0.152#g
        s#1\.0\.154#1.0.152#g" "$h/Cargo.toml" "$h/Cargo.lock" "$h"/*/Cargo.toml
export RUSTFLAGS="-Csymbol-mangling-version=v0 --remap-path-prefix=$vendor=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
export CARGO_INCREMENTAL=0
cargo +1.95.0 build --manifest-path "$h/Cargo.toml" --target-dir "$out/deps" --offline --locked --release -j1
lib=$out/deps/release/deps
deps=()
for dep in once_cell tikv_jemallocator ruint rmp rmp_serde; do
    rlib=("$lib"/lib"$dep"-*.rlib)
    test "${#rlib[@]}" = 1
    deps+=(--extern "$dep=${rlib[0]}")
done
rust=(rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=y -Ldependency="$lib" -A dead_code)
base="$items/RE-011-evm-block-vectors-3da0cd0/probe.rs"
sed '/^fn main()/,$d' "$base" > "$out/clone.rs"
cat "$pkg/clone.rs" >> "$out/clone.rs"
for variant in standard recheck_length; do
    cfg=()
    if [[ $variant != standard ]]; then cfg+=(--cfg "$variant"); fi
    mkdir "$out/$variant"
    "${rust[@]}" "${deps[@]}" -Ccodegen-units=16 -Clto=thin --crate-type=bin --emit=obj \
      "${cfg[@]}" "$out/clone.rs" --out-dir "$out/$variant"
done
cat "$out/clone.rs" "$pkg/clone_tests.rs" > "$out/tests.rs"
"${rust[@]}" "${deps[@]}" --test "$out/tests.rs" -o "$out/clone-checks"
"$out/clone-checks" --test-threads=1
for variant in signature standard_vec; do
    cfg=()
    if [[ $variant == standard_vec ]]; then cfg+=(--cfg standard_vec); fi
    mkdir "$out/$variant"
    "${rust[@]}" "${deps[@]}" -Ccodegen-units=16 -Clto=thin --crate-type=bin --emit=obj \
      -Csymbol-mangling-version=v0 "${cfg[@]}" "$pkg/sig.rs" --out-dir "$out/$variant"
done
cat "$pkg/sig.rs" "$pkg/sig_tests.rs" > "$out/sig_tests.rs"
"${rust[@]}" "${deps[@]}" --test "$out/sig_tests.rs" -o "$out/sig-checks"
"$out/sig-checks" --test-threads=1
