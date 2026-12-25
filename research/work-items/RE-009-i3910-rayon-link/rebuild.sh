#!/usr/bin/env bash
# #115 RE-009 #3910. One locked offline build, no executable is invoked.
set -euo pipefail
out=${1:?supply empty output path under work}
test ! -e "$out"
mkdir -p "$out"/{rayon,consumer}
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1
src=research/work-items/RE-009-i3910-checkpoint
base=src/node115-db/checkpoint-hash
pin=research/work-items/RE-009-i3923-abci-lthash-entry-link
rustc -vV
cargo -V
cp "$src-rayon"/{batch,record}.rs "$out/rayon"
cp "$src-consumers/batch.rs" "$out/consumer"
cp "$pin"/Cargo.{lock,toml} "$out/consumer"
sed '/^use std::io/,$d' research/work-items/RE-009-node115-abci-root-node-drop/probe.rs > "$out/rayon/allocator.rs"
cp "$out/rayon/allocator.rs" "$out/consumer"
echo "0cea0cd8013d2188b8fb8943e3341d096e80edf787261c4cb9400df901e6a71d  $out/consumer/Cargo.lock" | sha256sum -c -
echo "b34adc5cef5becfddaa9d9c9f363334dc16f3be6b51881b4d9e50e8d589913b8  $base/Cargo.lock" | sha256sum -c -
echo "42d7d96cf1d5ebbc747b37ff7c507a649a73abf6274a961bf118a896fcb7f38a  $out/rayon/allocator.rs" | sha256sum -c -
# Match the source prefix read from other Rayon slice helpers.
rayon=$PWD/src/node115-risk-spot-keyed-refresh/vendor/rayon-1.10.0
RUSTFLAGS="-Cembed-bitcode=yes -Coverflow-checks=yes --remap-path-prefix=$rayon=/home/ubuntu/hl/code_Mainnet/z_vendor/rayon" \
  cargo build --offline --locked --release -p rayon -p node115-abci --manifest-path "$base/Cargo.toml" --target-dir "$out/t"
cargo build --offline --locked --release -p blake3 --manifest-path "$out/consumer/Cargo.toml" --target-dir "$out/b3"
t=$out/t/release/deps
b=$out/b3/release/deps
args=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes)
rustc "${args[@]}" --crate-type rlib -Ccodegen-units=16 "$out/rayon/record.rs" -o "$out/librecord.rlib"
args+=(--crate-type staticlib -Clto=thin -L dependency="$t" --extern "rayon=$(echo "$t"/librayon-*.rlib)")
for lane in slot account contract; do
    for n in 12 24 16; do
        if [[ $n = 16 ]]; then
            srcdir=$out/consumer
            extra=(-L dependency="$b" --extern "blake3=$(echo "$b"/libblake3-*.rlib)")
        else
            srcdir=$out/rayon
            extra=(--extern "node115_abci=$(echo "$t"/libnode115_abci-*.rlib)" --extern "record=$out/librecord.rlib")
        fi
        unit=$out/$lane$n
        mkdir "$unit"
        rustc "${args[@]}" "${extra[@]}" -Ccodegen-units=$n --cfg "$lane" "$srcdir/batch.rs" -o "$unit/libbatch.a"
        (cd "$unit"
         mapfile -t objects < <(ar t libbatch.a | grep -E '^libbatch\.(batch\.|librecord\.record\.).*\.rcgu\.o$')
         ar x libbatch.a "${objects[@]}")
        echo "$lane $n CGU"
    done
done
