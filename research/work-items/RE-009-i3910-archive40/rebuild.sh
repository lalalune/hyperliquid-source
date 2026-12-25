#!/usr/bin/env bash
# Re-run both Rust ThinLTO roots from the saved source and dependency directories.
# Rustc writes only under a new scratch directory. Neither static archive runs.
set -euo pipefail
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1 RUSTUP_TOOLCHAIN=1.95.0
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
here=$(cd "$(dirname "$0")" && pwd)
journal=$(cd "${1:?journal-more build directory}" && pwd)
archive=$(cd "${2:?archive-cross build directory}" && pwd)
mkdir "${3:?new output directory}"
out=$(cd "$3" && pwd)
mkdir "$out/account" "$out/linked"
rustc +1.95.0 -vV
python3 --version
ar --version | sed -n '1p'

external() {
    local root=$1 pkg=$2
    local candidates=("$root"/lib"$pkg"-*.rlib)
    test "${#candidates[@]}" = 1
    test -f "${candidates[0]}"
    flags+=(--extern "$pkg=${candidates[0]}")
}
members() {
    local directory=$1 name=$2 prefix=$3
    (
        cd "$directory"
        mapfile -t units < <(ar t "$name" | grep -E "$prefix")
        test "${#units[@]}" -gt 0
        ar x "$name" "${units[@]}"
        echo "$name ${#units[@]} object members"
        sha256sum "$name"
    )
}
d=$journal/target/release/deps
w=$journal/base/release/deps
flags=(+1.95.0 -Copt-level=3 -Coverflow-checks=yes -L "dependency=$d" --edition=2024
       -Ccodegen-units=16 -Clto=thin --cfg account -L "dependency=$w")
flags+=(--extern "serde=$(cat "$journal/serde")")
external "$d" alloy_primitives
external "$d" serde_json
flags+=(--extern "lf=$journal/liblf.rlib")
for pkg in chrono anyhow node115_base; do
    external "$w" "$pkg"
done
echo "account, Rust 2024, opt 3, checked arithmetic, ThinLTO, 16 units"
rustc "${flags[@]}" --crate-type staticlib "$journal/account/frame.rs" -o "$out/account/libframe.a"
members "$out/account" libframe.a '^libframe\..*rcgu\.o$'

d=$archive/deps/release/deps
e=$archive/evm/release/deps
src=$archive/linked
flags=(+1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0
       -Cllvm-args=-threads=1 -L "dependency=$d" -L "dependency=$src" -Awarnings -L "dependency=$e")
for pkg in rocksdb tikv_jemallocator chrono; do
    external "$d" "$pkg"
done
for pkg in rmp_serde rmp serde serde_json alloy_primitives evm_ser_wire const_hex itoa; do
    external "$e" "$pkg"
done
for pkg in base table codec tracker; do
    flags+=(--extern "$pkg=$src/lib$pkg.rlib")
done
echo "linked, Rust 2021, opt 3, checked arithmetic, ThinLTO, 32 units"
(
    cd "$src"
    rustc "${flags[@]}" --crate-type=staticlib --crate-name=evm_ser -Ccodegen-units=32 -Clto=thin \
        src/probe.rs -o "$out/linked/app.a"
)
members "$out/linked" app.a '^app\.evm_ser\..*rcgu\.o$'
python3 -B "$here/capture40.py" "$out/account" "$out/linked" "$out/compiler.json"
sha256sum "$out/compiler.json" | cut -d' ' -f1
cmp "$out/compiler.json" "$here/compiler.json"
echo "All detached compiler records identical"
