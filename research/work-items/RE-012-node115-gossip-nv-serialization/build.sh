#!/usr/bin/env bash
# Run from the repository root. Use a separate target directory for each run.
set -euo pipefail
out=${1:?relative target directory under work}
p=research/work-items/RE-012-node115-gossip-nv-serialization
prior="$p/../RE-012-node115-gossip-error-ownership"
export CARGO_TARGET_DIR="$PWD/$out"
export CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_LTO=thin
if [[ -z "${DEPS_DIR:-}" ]]; then
    mkdir -p "$out/alloc"
    cp "$prior/probe.toml" "$out/alloc/Cargo.toml"
    cp "$prior/probe.lock" "$out/alloc/Cargo.lock"
    cp "$prior/error.rs" "$out/alloc/"
    cargo +1.95.0 build --locked --offline --release -p tikv-jemallocator \
        --manifest-path "$out/alloc/Cargo.toml"
    DEPS_DIR="$out/release"
fi
CARGO_HOME="$CARGO_TARGET_DIR/empty-home" cargo +1.95.0 build --locked --offline \
    --release --lib --manifest-path src/node-runtime/Cargo.toml
dep="$out/release/deps"
obj="$out/nv-objects"
mkdir -p "$obj"
lib() {
    local paths=("$dep"/lib"$1"-*.rlib)
    [[ ${#paths[@]} == 1 && -f "${paths[0]}" ]]
    printf '%s' "--extern=$1=${paths[0]}"
}
flags=(rustc +1.95.0 -Copt-level=3 -Coverflow-checks=yes -Cpanic=unwind -Ldependency="$dep")
"${flags[@]}" --edition=2021 -Crelocation-model=pie --crate-type=rlib --crate-name=serde_json \
    "$(lib memchr)" "$(lib itoa)" "$(lib zmij)" "$(lib serde_core)" \
    '--cfg=feature="std"' '--cfg=feature="raw_value"' '--cfg=feature="unbounded_depth"' \
    '--cfg=fast_arithmetic="64"' src/node-runtime/vendor/serde_json-1.0.154/src/lib.rs \
    -o "$obj/libserde_json.rlib"
native=("$DEPS_DIR"/build/tikv-jemalloc-sys-*/out/lib)
jemalloc=("$DEPS_DIR"/deps/libtikv_jemallocator-*.rlib)
[[ ${#native[@]} == 1 && ${#jemalloc[@]} == 1 ]]
"${flags[@]}" --edition=2024 -Crelocation-model=pic --crate-type=cdylib -Clto=thin \
    -Csave-temps -Ccodegen-units=16 "$(lib serde)" --extern "serde_json=$obj/libserde_json.rlib" \
    -L "dependency=$DEPS_DIR/deps" -L "native=${native[0]}" \
    --extern "tikv_jemallocator=${jemalloc[0]}" "$p/probe.rs" --out-dir "$obj"
sha256sum "$obj"/probe.probe.*.rcgu.o
unset CARGO_PROFILE_RELEASE_PANIC CARGO_PROFILE_RELEASE_LTO
python3 -B "$p/fields.py" "$out/fields"
