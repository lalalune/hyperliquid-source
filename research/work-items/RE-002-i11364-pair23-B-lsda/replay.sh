#!/usr/bin/env bash
# Run at repository root. Only host build scripts and compilers execute.
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
out=${1:?pass a new directory under work}
[[ ! -e "$out" ]] || { echo 'Use a fresh output directory' >&2; exit 1; }
mkdir -p "$out"
out=$(cd "$out" && pwd)
export CARGO_BUILD_JOBS=1 PYTHONDONTWRITEBYTECODE=1
rustc +1.95.0 -Vv
cargo +1.95.0 -V
for wave in 6 7; do
    crate="research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave$wave/harness"
    CARGO_TARGET_DIR="$out/w$wave" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
    RUSTFLAGS="-C save-temps --cap-lints allow " \
    cargo +1.95.0 --config 'target.x86_64-unknown-linux-gnu.linker="/usr/bin/true"' \
      --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-link-lib=[]' \
      --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-cfg=["prefixed"]' \
      build --release --offline --locked --target x86_64-unknown-linux-gnu \
      --manifest-path "$crate/Cargo.toml"
done
deps="$out/w6/x86_64-unknown-linux-gnu/release/deps"
allocators=("$deps"/libtikv_jemallocator-*.rlib)
[[ ${#allocators[@]} == 1 && -f "${allocators[0]}" ]]
for variant in local control last repeat; do
    flags=()
    if [[ $variant != last ]]; then flags+=(--cfg list); fi
    if [[ $variant == control ]]; then flags+=(--cfg may_unwind); fi
    mkdir "$out/$variant"
    rustc +1.95.0 --target x86_64-unknown-linux-gnu --crate-type=lib --edition=2021 \
      --remap-path-prefix="$packet"=/lsda --emit=obj,llvm-ir -C opt-level=3 -C overflow-checks=yes -C codegen-units=1 \
      -L dependency="$deps" --extern "tikv_jemallocator=${allocators[0]}" \
      "$packet/arc.rs" --out-dir "$out/$variant" ${flags[@]+"${flags[@]}"}
done
cmp "$out/local/arc.o" "$out/repeat/arc.o"
echo 'Local and repeat Rust objects are byte identical.'
for variant in map infallible map-repeat; do
    flags=()
    if [[ $variant == infallible ]]; then flags+=(--cfg infallible); fi
    mkdir "$out/$variant"
    rustc +1.95.0 --target x86_64-unknown-linux-gnu --crate-type=lib --edition=2021 \
      --remap-path-prefix="$packet"=/lsda --emit=obj,llvm-ir -C opt-level=3 \
      -C overflow-checks=yes -C codegen-units=1 -L dependency="$deps" \
      --extern "tikv_jemallocator=${allocators[0]}" "$packet/tree.rs" \
      --out-dir "$out/$variant" ${flags[@]+"${flags[@]}"}
done
cmp "$out/map/tree.o" "$out/map-repeat/tree.o"
echo "Map and repeat Rust objects are byte identical."
python3 "$packet/compare.py" "$out" > "$out/records.json"
cmp "$packet/records.json" "$out/records.json"
echo 'All observations reproduce.'
