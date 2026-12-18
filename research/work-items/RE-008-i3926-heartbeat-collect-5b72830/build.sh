#!/bin/bash
set -eu
base=$1
d=$(dirname "$0")
src=research/work-items/RE-001-node115-foundation-latency-status
test ! -e "$base"
mkdir -p "$base"/{home,primary,borrow,wide}
sha256sum "$d/query9.rs" "$src/src/main.rs" "$src/Cargo.lock"
CARGO_HOME="$base/home" RUSTFLAGS=-Csymbol-mangling-version=v0 cargo +1.95.0 build --offline --locked --release -j4 --manifest-path "$src/Cargo.toml" --target-dir "$base/out"
dep="$base/out/release/deps"
flags=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 -Clto=thin -Csave-temps
       -Cllvm-args=-inline-threshold=100 -Cllvm-args=-import-instr-limit=60 -L dependency="$dep")
for name in base chrono tikv_jemallocator;do
    lib=("$dep"/lib"$name"-*.rlib)
    test "${#lib[@]}" = 1
    flags+=(--extern "$name=${lib[0]}")
done
cp "$src/src/main.rs" "$base/status.rs"
cp "$d/query9.rs" "$base/query9.rs"
rustc +1.95.0 "${flags[@]}" --out-dir "$base/primary" "$base/query9.rs"
sed 's/find_map(move /find_map(/' "$d/query9.rs" > "$base/query9.rs"
rustc +1.95.0 "${flags[@]}" --out-dir "$base/borrow" "$base/query9.rs"
cp "$d/query9.rs" "$base/query9.rs"
sed 's/Key(\[u8; 20\])/Key([u8; 28])/' "$src/src/main.rs" > "$base/status.rs"
rustc +1.95.0 "${flags[@]}" --out-dir "$base/wide" "$base/query9.rs"
