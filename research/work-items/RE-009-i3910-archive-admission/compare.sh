#!/usr/bin/env bash
# Compare the shipped sources with the old archive, using only compiled Rust.
set -euo pipefail
p=research/work-items/RE-009-i3910
here=$p-archive-admission
probe=$p-alt39
src=src/node115-db/archive-block
target=${1:?Linux decode-reference release target}
out=${2:?new scratch directory}
test ! -e "$out"
mkdir -p "$out"
sha256sum -c "$here/SOURCES.sha256"
python3 -B "$p-process-lock/project.py" archive-admission "$out/prior"
rustc +1.95.0 -vV
deps=$target/x86_64-unknown-linux-gnu/release/deps
flags=(--edition=2024 -Coverflow-checks=yes -Ccodegen-units=1 -Cllvm-args=-threads=1
       -L "dependency=$deps" -L "dependency=$target/release/deps")
for name in alloy_consensus alloy_eips alloy_primitives alloy_serde serde node115_base once_cell rmp_serde tikv_jemallocator; do
    lib=("$deps/lib$name"-*.rlib)
    test "${#lib[@]}" -eq 1
    sha256sum "${lib[0]}"
    flags+=(--extern "$name=${lib[0]}")
done
for mode in original retained; do
    dir=$out/$mode
    mkdir "$dir"
    root=.
    ty=SignedAuthorizationWire
    if [[ $mode == original ]]; then
        root=$out/prior
        ty=SignedAuthorization
    fi
    cp "$root/$src"/{lib,checked,transaction,wire}.rs "$dir"
    sha256sum "$dir"/{lib,checked,transaction,wire}.rs
    rustc +1.95.0 "${flags[@]}" -Copt-level=2 -Clinker-plugin-lto --crate-type rlib \
        --crate-name "$mode" "$dir/lib.rs" -o "$out/lib$mode.rlib"
    cp "$probe/layout.rs" "$dir"
    echo "pub type Retained = $ty;" >>"$dir/transaction.rs"
    rustc +1.95.0 "${flags[@]}" -Copt-level=3 --emit=obj "$dir/layout.rs" -o "$dir/layout.o"
done
python3 -B "$probe/layout-extract.py" "$out" "$out/layout.json"
cmp "$probe/layout.json" "$out/layout.json"
rustc +1.95.0 "${flags[@]}" -Copt-level=2 -Clto=thin --test --crate-name layout_tests \
    --extern "original=$out/liboriginal.rlib" --extern "retained=$out/libretained.rlib" \
    "$probe/layout-tests.rs" -o "$out/check"
"$out/check" --test-threads=1 --nocapture
