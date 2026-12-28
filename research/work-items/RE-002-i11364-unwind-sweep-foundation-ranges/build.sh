#!/usr/bin/env bash
# RE-001 #3906 and RE-002 #11364. Rust 1.95.0 on Linux x86-64.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
p=research/work-items
packet="$p/RE-002-i11364-unwind-sweep-foundation-ranges"
history="$p/RE-001-node115-history-range-4dce320"
split=RE-009-node115-abci-history-split-off
step="$p/RE-009-node115-i3923-step2-a"
uint="$p/RE-001-node115-foundation-split-off-u256"
mkdir -p work
out=$(mktemp -d "$PWD/work/range-frames.XXXXXXXX")
echo "$out"
export CARGO_INCREMENTAL=0
mkdir "$out"/{history,history-v0,outlined,search,keep,standalone,paired,tracker4,tracker6}
cp "$packet/collect.sh" "$out/"
chmod +x "$out/collect.sh"
common=(+1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes)
target=--target=x86_64-unknown-linux-gnu

bash "$p/RE-001-foundation-range-2dbda10/build.sh" "$out/address"
cp "$history/probe.rs" "$p/RE-001-node115-range-2dbd7c0/mymap.rs" "$out/history/"
for variant in history history-v0; do
    flags=()
    if [[ $variant == history-v0 ]]; then flags+=(-Csymbol-mangling-version=v0); fi
    rustc "${common[@]}" "$target" --crate-type=cdylib --emit=obj -Clto=thin -Ccodegen-units=5 \
        "${flags[@]}" --out-dir "$out/$variant" "$out/history/probe.rs"
done
rustc "${common[@]}" -Awarnings -Clto=thin -Ccodegen-units=16 --emit=obj \
    --out-dir "$out/outlined" "$p/$split/probe/split.rs"
rustc "${common[@]}" -Awarnings -Clto=thin -Ccodegen-units=6 "$target" --emit=obj \
    --out-dir "$out/search" "$p/RE-009-node115-abci-history-split-search/split.rs"

# Keep the upstream search helper in a separate crate, as in RE-009 #3923.
mkdir -p "$out/$split/probe"
cp "$p/$split/probe/alloc.rs" "$out/$split/probe/"
sed '/^fn main() {$/,$d' "$step/split.rs" >"$out/keep/split.rs"
cat "$packet/retain.rs" >>"$out/keep/split.rs"
driver=(-Cllvm-args=-threads=1 -Clto=thin --emit=obj,link -Clinker="$out/collect.sh")
rustc "${common[@]}" "$target" -Cllvm-args=-threads=1 --crate-type=rlib --crate-name=ring \
    -Cembed-bitcode=yes -Ccodegen-units=1 "$step/partition.rs" -o "$out/libring.rlib"
rustc "${common[@]}" "$target" "${driver[@]}" -Ccodegen-units=8 --out-dir "$out/keep" \
    --extern ring="$out/libring.rlib" "$out/keep/split.rs"
rustc "${common[@]}" "$target" "${driver[@]}" -Ccodegen-units=8 --out-dir "$out/standalone" \
    --extern ring="$out/libring.rlib" "$step/split.rs"

# Reuse the locked allocator and U256 dependencies. Neither driver is run.
RUSTFLAGS=-Csave-temps cargo +1.95.0 build --manifest-path "$uint/Cargo.toml" \
    --release --offline --locked -j3 --bins --target-dir "$out/uint"
deps="$out/uint/release/deps"
lib=("$deps"/libsplit_off_u256-*.rlib)
[[ ${#lib[@]} == 1 ]]
rustc "${common[@]}" "${driver[@]}" -Ccodegen-units=16 -Ldependency="$deps" \
    --extern split_off_u256="${lib[0]}" --out-dir "$out/paired" "$packet/probe.rs"

# The tracker script creates two copies in work/ and runs base_stub's own tests.
bash "$p/RE-001-node115-residual-tracker-splits/build.sh" "$out/tracker"
deps="$out/tracker/target/release/deps"
libs=(-Ldependency="$deps")
for name in base_stub tikv_jemallocator; do
    lib=("$deps"/lib"$name"-*.rlib)
    [[ ${#lib[@]} == 1 ]]
    libs+=(--extern "$name=${lib[0]}")
done
for width in 4 6; do
    rustc "${common[@]}" -Cllvm-args=-threads=1 -Clto=thin -Ccodegen-units=10 \
        -Cllvm-args=-inline-threshold=225 -Cllvm-args=-import-instr-limit=72 --emit=obj \
        "${libs[@]}" --out-dir "$out/tracker$width" "$out/tracker/row$width/main_stub/src/bin/w7_split.rs"
done
python3 -B "$packet/replay.py" --objects "$out"
