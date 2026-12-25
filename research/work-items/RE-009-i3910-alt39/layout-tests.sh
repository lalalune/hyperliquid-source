#!/usr/bin/env bash
# Use existing Linux decode-reference target dependencies in read-only mode.
set -euo pipefail
src=$1
target=$2
out=$3
d=$target/x86_64-unknown-linux-gnu/release/deps
host=$target/release/deps
here=$(cd "$(dirname "$0")" && pwd)
mkdir "$out"
rustc +1.95.0 -vV
sha256sum "$src"/{lib,checked,transaction,wire}.rs "$here"/{retained.patch,checked.patch,layout-tests.rs}
args=()
for crate in alloy_consensus alloy_eips alloy_primitives alloy_serde serde node115_base once_cell rmp_serde; do
    f=$(echo "$d/lib$crate"-*.rlib)
    test -f "$f"
    sha256sum "$f"
    args+=(--extern "$crate=$f")
done
flags=(--edition=2024 -Copt-level=2 -Coverflow-checks=yes -Ccodegen-units=1
       -L "dependency=$d" -L "dependency=$host" -Cllvm-args=-threads=1)
for name in original retained; do
    path=$out/$name
    mkdir "$path"
    cp "$src"/{lib,checked,transaction,wire}.rs "$path/"
    if [[ $name == retained ]]; then
        (cd "$path";patch -p1 < "$here/retained.patch";patch -p1 < "$here/checked.patch")
    fi
    rustc +1.95.0 "${flags[@]}" "${args[@]}" --crate-type rlib --crate-name "$name" \
        -Clinker-plugin-lto "$path/lib.rs" -o "$out/lib$name.rlib"
done
rustc +1.95.0 "${flags[@]}" "${args[@]}" --test --crate-name layout_tests -Clto=thin \
    --extern "original=$out/liboriginal.rlib" --extern "retained=$out/libretained.rlib" \
    "$here/layout-tests.rs" -o "$out/check"
"$out/check" --test-threads=1 --nocapture
