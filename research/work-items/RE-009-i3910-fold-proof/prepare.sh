#!/usr/bin/env bash
# RE-009 #3910. Locked dependencies of the checkpoint-placement probe.
set -euo pipefail
p=$(cd research/work-items/RE-009-i3910-checkpoint-placement && pwd)
out=${1:?fresh directory beneath work}
mkdir -p "$out"
out=$(cd "$out" && pwd)
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1
export RUSTUP_TOOLCHAIN=1.95.0
rustc -vV
cargo -V
support=src/node115-db/checkpoint-hash
base=research/work-items/RE-009-node115-db-table-delete
echo "b34adc5cef5becfddaa9d9c9f363334dc16f3be6b51881b4d9e50e8d589913b8  $support/Cargo.lock" | sha256sum -c -
echo "7010a31b79d2089fe6e4e90780ae66a4b87c02304eaf2c2e46960d53e015ecc2  $base/Cargo.lock" | sha256sum -c -
export CARGO_TARGET_DIR="$out/support"
export RUSTFLAGS="-Cembed-bitcode=yes -Coverflow-checks=yes"
cargo build --offline --locked --release --manifest-path "$support/Cargo.toml" -p node115-abci -p rayon
libs="$CARGO_TARGET_DIR/release/deps"
export CARGO_TARGET_DIR="$out/target"
rocks=$(cargo metadata --format-version 1 --locked --offline --manifest-path "$base/Cargo.toml" |
    python3 -c 'from pathlib import Path; import json, sys
r, = [s for s in json.load(sys.stdin)["packages"] if (s["name"],s["version"]) == ("rocksdb","0.21.0")]
print(Path(r["manifest_path"]).parent)')
# The directory prefix is independently visible in three other iterator users.
export RUSTFLAGS="-C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all --remap-path-prefix=$rocks=/home/ubuntu/hl/code_Mainnet/z_vendor/rocksdb"
cargo build --offline --locked --release --manifest-path "$base/Cargo.toml"
d="$CARGO_TARGET_DIR/release/deps"
args=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -L "dependency=$d")
for crate in revm_bytecode alloy_primitives serde rmp_serde tikv_jemallocator base64 rocksdb; do
    args+=(--extern "$crate=$(echo "$d"/lib"$crate"-*.rlib)")
done
rustc "${args[@]}" -Ccodegen-units=16 -Cembed-bitcode=yes --crate-name rows --crate-type rlib "$p/rows.rs" -o "$out/librows.rlib"
args+=(-L "dependency=$libs" --extern "rayon=$(echo "$libs"/librayon-*.rlib)"
       --extern "node115_abci=$(echo "$libs"/libnode115_abci-*.rlib)" --extern "rows=$out/librows.rlib")
printf '%s\0' "${args[@]}" >"$out/rustc.argv"
