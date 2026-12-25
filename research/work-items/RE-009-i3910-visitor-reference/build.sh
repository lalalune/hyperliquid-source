#!/usr/bin/env bash
# Repository root, cached dependencies only. The resulting probes do not run.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
out=${1:?separate scratch directory}
mkdir -p "$out"
out=$(cd "$out" && pwd)
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1
export RUSTUP_TOOLCHAIN=1.95.0
rustc -vV
cargo -V
if [[ -n "${JEMALLOC_OVERRIDE:-}" ]]; then sha256sum "$JEMALLOC_OVERRIDE"; fi

support=src/node115-db/checkpoint-hash
base=research/work-items/RE-009-node115-db-table-delete
cp=research/work-items/RE-009-i3910-checkpoint-placement
echo "b34adc5cef5becfddaa9d9c9f363334dc16f3be6b51881b4d9e50e8d589913b8  $support/Cargo.lock" | sha256sum -c -
echo "7010a31b79d2089fe6e4e90780ae66a4b87c02304eaf2c2e46960d53e015ecc2  $base/Cargo.lock" | sha256sum -c -

# Keep the two existing independent Cargo builds and their actual dependency graphs.
export CARGO_TARGET_DIR="$out/support"
export RUSTFLAGS="-Cembed-bitcode=yes -Coverflow-checks=yes"
cargo build --offline --locked --release --manifest-path "$support/Cargo.toml" -p node115-abci -p rayon
libs="$CARGO_TARGET_DIR/release/deps"
export CARGO_TARGET_DIR="$out/target"
rocks=$(cargo metadata --format-version 1 --locked --offline --manifest-path "$base/Cargo.toml" |
    python3 -B -c 'from pathlib import Path; import json, sys
r, = [s for s in json.load(sys.stdin)["packages"] if (s["name"],s["version"]) == ("rocksdb","0.21.0")]
print(Path(r["manifest_path"]).parent)')
export RUSTFLAGS="-C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all --remap-path-prefix=$rocks=/home/ubuntu/hl/code_Mainnet/z_vendor/rocksdb"
cargo build --offline --locked --release --manifest-path "$base/Cargo.toml" --message-format=json >"$out/db.json"
d=$CARGO_TARGET_DIR/release/deps

# Same lock with bytes 1.11.1, used only for the public revm 43 support set.
# Keep the originals untouched. No dependency is resolved by mtime.
old=$out/revm
mkdir -p "$old"
cp -a "$base"/{Cargo.lock,Cargo.toml,src,rocks-sys} "$old/"
cargo update --offline --manifest-path "$old/Cargo.toml" -p bytes --precise 1.11.1
echo "9f8c7118d58cf21f1f81acafa6e44affa97c7717786addbed5e0eab4b6240057  $old/Cargo.lock" | sha256sum -c -
cargo build --offline --locked --release --manifest-path "$old/Cargo.toml" \
    -p alloy-primitives -p serde -p once_cell -p bitvec --message-format=json >"$out/revm.json"
rlib() {
    python3 -B - "$out/$1.json" "$2" <<'PY'
import json, sys
with open(sys.argv[1]) as source:
    name, = {f for r in map(json.loads,source) if r['reason']=='compiler-artifact'
             and r['target']['name']==sys.argv[2] for f in r['filenames'] if f.endswith('.rlib')}
print(name)
PY
}
archive() {
    local path=("${CARGO_HOME:-$HOME/.cargo}"/registry/cache/index.crates.io-*/"$1-43.0.0.crate")
    test "${#path[@]}" -eq 1
    echo "$2  ${path[0]}" | sha256sum -c -
    tar -xzf "${path[0]}" -C "$old"
}
archive revm-bytecode c8d38e16b72ec1c836ec8490562bfb21003165ea8bc496086bf345680a6e6c41
archive revm-primitives f1f4ba1a5757fe4398262290422c371556fcebf236f762f7ed7ff2c56768a63c

flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -L "dependency=$d" -L "dependency=$old")
lib=("${flags[@]}" --cfg 'feature="std"' --cfg 'feature="serde"' -Clinker-plugin-lto --crate-type lib \
     --extern "serde=$(rlib revm serde)" --out-dir "$old")
rustc "${lib[@]}" --crate-name revm_primitives --extern "once_cell=$(rlib revm once_cell)" \
    --extern "alloy_primitives=$(rlib revm alloy_primitives)" "$old/revm-primitives-43.0.0/src/lib.rs"
rustc "${lib[@]}" -Copt-level=2 --crate-name revm_bytecode --extern "primitives=$old/librevm_primitives.rlib" \
    --extern "bitvec=$(rlib revm bitvec)" "$old/revm-bytecode-43.0.0/src/lib.rs"

for crate in alloy_primitives serde; do
    flags+=(--extern "$crate=$(rlib revm "$crate")")
done
for crate in rmp_serde tikv_jemallocator base64 rocksdb; do
    flags+=(--extern "$crate=$(rlib db "$crate")")
done
flags+=(--extern "revm_bytecode=$old/librevm_bytecode.rlib")
thin=(-Clto=thin -Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all)

scan=$out/scanners
mkdir -p "$scan"
sed 's#../RE-009-i3910-slot-scan-match/rowerror.rs#'"$PWD"'/research/work-items/RE-009-i3910-slot-scan-match/rowerror.rs#' \
    "$cp/rows.rs" >"$scan/rows.rs"
cat "$p/growth.rs" >>"$scan/rows.rs"
sed '/^fn main() {/a\    black_box(rows::append_aligned as fn(\&mut Vec<rows::Aligned>, rows::Aligned));' \
    "$cp/probe.rs" >"$scan/probe.rs"
rustc "${flags[@]}" -Ccodegen-units=16 -Cembed-bitcode=yes --crate-name rows --crate-type rlib \
    "$scan/rows.rs" -Cllvm-args=-inline-cold-callsite-threshold=110 -Cllvm-args=-inlinecold-threshold=110 \
    -o "$scan/librows.rlib"
rustc "${flags[@]}" -L "dependency=$libs" --extern "rayon=$(echo "$libs"/librayon-*.rlib)" \
    --extern "node115_abci=$(echo "$libs"/libnode115_abci-*.rlib)" --extern "rows=$scan/librows.rlib" \
    -Ccodegen-units=14 "${thin[@]}" --crate-name probe "$scan/probe.rs" -o "$scan/probe"

# Keep actual sibling reads and deletes alive. Two codegen units permit
# promotion of the RocksDB handle at the shared write call.
erase=research/work-items/RE-009-i3923-abci-lthash-erase/probe.rs
entry=research/work-items/RE-009-i3923-abci-lthash-entry-link/entry.rs
db=research/work-items/RE-009-i3923-abci-lthash-arc-link
visit=$out/delete
mkdir -p "$visit"
{
    echo '#![allow(dead_code)]'
    echo '#[global_allocator]'
    echo 'static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;'
    sed -n '/^\/\/ Only the start/,/^type Read<T>/p' "$erase"
    sed -n '/^trait NativeBytes/,/^fn main() {/{ /^fn main() {/!p; }' "$entry"
    echo 'use revm_bytecode::Bytecode as Code;type Hash = [u8; 32];'
    sed 's/prefix.clone()/copy_prefix(prefix)/g;s/std::array::from_fn(|i| k\[i\])/k.map(|b| b)/g' "$db/rocks.rs"
    cat "$db/prefix.rs" "$p/keep.rs"
} >"$visit/combined.rs"
sha256sum "$scan/probe.rs" "$visit/combined.rs"
rustc --edition=2021 -Copt-level=3 -Coverflow-checks=yes -L "dependency=$d" -L "dependency=$old" \
    --extern "revm_bytecode=$old/librevm_bytecode.rlib" --extern "tikv_jemallocator=$(rlib db tikv_jemallocator)" \
    --extern "rocksdb=$(rlib db rocksdb)" -Ccodegen-units=2 "${thin[@]}" \
    --crate-name linked "$visit/combined.rs" --out-dir "$visit"
