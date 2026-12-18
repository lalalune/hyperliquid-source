#!/usr/bin/env bash
set -eu
packet=$(cd "$(dirname "$0")" && pwd)
h=research/work-items/RE-011-node115-evm-block-writers/harness
mkdir "$1"
out=$(cd "$1" && pwd)
export CARGO_TARGET_DIR="$out/target"
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 --remap-path-prefix=$PWD/src/node-runtime/vendor/serde_json-1.0.154=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
(cd "$h" && cargo +1.95.0 build --release --offline --locked -j5 \
  --config profile.release.package.evm_ser.codegen-units=10)
d=$CARGO_TARGET_DIR/release/deps
args=()
for name in serde rmp rmp_serde serde_json evm_ser_wire alloy_primitives tikv_jemallocator; do
    libs=("$d"/lib"$name"-*.rlib)
    test "${#libs[@]}" = 1
    args+=(--extern "$name=${libs[0]}")
done
cp -R "$h/l/src" "$out/src"
patch -d "$out/src" -p1 < "$packet/evm.patch"
cat "$h/l/src/lib.rs" > "$out/src/probe.rs"
cat >> "$out/src/probe.rs" <<'RS'

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() { exercise(); }
RS
for variant in normal control; do
    mkdir "$out/$variant"
    if [[ $variant == control ]]; then
        sed -i '/pub read_precompile_calls:/i\    #[serde(rename = "read_precompile_callx")]' "$out/src/evm.rs"
    fi
    rustc +1.95.0 --edition=2021 --crate-type=bin --crate-name evm_ser --emit=obj \
      -Copt-level=3 -Coverflow-checks=y -Ccodegen-units=10 -Clto=thin \
      -Csymbol-mangling-version=v0 -Ldependency="$d" "${args[@]}" \
      "$out/src/probe.rs" --out-dir "$out/$variant"
done
