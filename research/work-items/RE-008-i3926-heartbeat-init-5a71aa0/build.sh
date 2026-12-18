#!/bin/bash
set -eu
dir=$1
src=research/work-items/RE-001-node115-foundation-latency-status
test ! -e "$dir"
mkdir -p "$dir"/{home,primary,control}
CARGO_HOME="$dir/home" RUSTFLAGS=-Csymbol-mangling-version=v0 cargo +1.95.0 build --offline --locked --release -j4 --manifest-path "$src/Cargo.toml" --target-dir "$dir/out"
dep="$dir/out/release/deps"
flags=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Csave-temps -Cllvm-args=-threads=4 -L dependency="$dep")
for name in base chrono tikv_jemallocator; do
    lib=("$dep"/lib"$name"-*.rlib)
    flags+=(--extern "$name=${lib[0]}")
done
for mode in primary control; do
    units=5
    if test "$mode" = control; then units=4; fi
    rustc +1.95.0 "${flags[@]}" -Ccodegen-units="$units" --out-dir "$dir/$mode" "$(dirname "$0")/row.rs"
done

# Diagnostic constructor variation. Same layout, separate aggregate construction.
mkdir "$dir/loop"
sed -e '/^    #\[unsafe(no_mangle)\]/c\    #[inline(always)]' \
    -e 's/history: stats::history(time),/history: { let [record] = std::array::from_fn(|_| stats::history(time)); record },/' \
    "$(dirname "$0")/row.rs" > "$dir/loop/row.rs"
rustc +1.95.0 "${flags[@]}" -Ccodegen-units=5 --out-dir "$dir/loop" "$dir/loop/row.rs"

# Same five units and dependency graph. Change just the EMA scale in the negative.
mkdir "$dir"/{matched,scale}
cp "$(dirname "$0")/populate.rs" "$dir/matched/row.rs"
sed 's/seconds: 180\.,/seconds: 179.,/' "$dir/matched/row.rs" > "$dir/scale/row.rs"
for mode in matched scale; do
    rustc +1.95.0 "${flags[@]}" -Ccodegen-units=5 --out-dir "$dir/$mode" "$dir/$mode/row.rs"
done
