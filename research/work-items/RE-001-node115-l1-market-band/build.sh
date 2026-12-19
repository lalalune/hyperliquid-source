#!/usr/bin/env bash
set -eu
p=research/work-items/RE-001-node115-l1-market-band
w=work/l1-market-band
mkdir -p "$w"
git show 5b75fa47b95c32c2886c75532a326a384631fcd3:src/node115-base/src/build_mode.rs > "$w/cache.rs"
git show 5b75fa47b95c32c2886c75532a326a384631fcd3:src/l1-shared/src/hyperliquidity.rs > "$w/hyperliquidity.rs"
cp "$p/band.rs" "$w/band.rs"
rustc +1.95.0 -Vv
build() {
    rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes \
        -Ccodegen-units=16 -Cllvm-args=-threads=2 "$@"
}
for label in first second default; do
    out="$w/$label"
    mkdir -p "$out"
    flags=()
    if [ "$label" != default ]; then
        flags=(-Cllvm-args=-likely-branch-weight=500)
    fi
    build "${flags[@]}" --crate-type=rlib -Cembed-bitcode=yes --out-dir "$out" "$w/cache.rs"
    build --crate-type=cdylib -Clto=thin --extern cache="$out/libcache.rlib" \
        -Clinker=true -Csave-temps --out-dir "$out" "$w/band.rs"
done
mkdir -p "$w/swapped"
cp "$p/band.rs" "$w/swapped/band.rs"
sed "s/cap >= lo_min/lo_min <= cap/" "$w/hyperliquidity.rs" > "$w/swapped/hyperliquidity.rs"
build --crate-type=cdylib -Clto=thin --extern cache="$w/first/libcache.rlib" \
    -Clinker=true -Csave-temps --out-dir "$w/swapped" "$w/swapped/band.rs"
build --test "$w/band.rs" --extern cache="$w/first/libcache.rlib" -o "$w/test"
"$w/test"
