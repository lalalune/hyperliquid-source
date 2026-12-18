#!/usr/bin/env bash
set -euo pipefail
src=$(dirname "$0")
out=${1:?fresh directory under work}
mkdir "$out"
manifest=research/work-items/RE-002-node115-btree-search-keys
echo "057bf83e35024116efa8b72d407696c85d6a2e9bc05971c6de49a6ce3d37d37e  $manifest/Cargo.lock" | sha256sum -c -
cargo +1.95.0 build -j4 --offline --locked --release --manifest-path "$manifest/Cargo.toml" --target-dir "$out/target" -p ruint
d=$out/target/release/deps
args=(+1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=1
      -Cllvm-args=-inline-threshold=130 -L dependency="$d" --extern ruint="$(echo "$d"/libruint-*.rlib)")
rustc "${args[@]}" --test "$src/tree.rs" -o "$out/tests"
"$out/tests" --test-threads=1
for cfg in normal wide limbs; do
    mkdir "$out/$cfg"
    rustc "${args[@]}" --cfg "$cfg" -Clto=thin --crate-type staticlib "$src/tree.rs" -o "$out/$cfg/libtree.a"
    (cd "$out/$cfg"
     mapfile -t objects < <(ar t libtree.a | grep '^libtree\.tree\..*\.rcgu\.o$')
     test "${#objects[@]}" -gt 0
     ar x libtree.a "${objects[@]}"
     nm -S "${objects[@]}" | grep -E ' [tT] .*11search_tree17h')
done
# Compile the same key order in the store probe. Do not link or execute it.
mkdir "$out/store"
base=research/work-items/RE-009-i3923-abci-lthash-stores/probe.rs
echo "4e8587060d85f490e20253c78f344c62eca09655873c6654ae756c55dfd9e7ce  $base" | sha256sum -c -
sed '/^use std::io/,$d' research/work-items/RE-009-node115-abci-root-node-drop/probe.rs >"$out/allocator.rs"
sed -e '/^#\[repr(C)\]$/{N;s/#\[repr(C)\]\npub struct Slot(\[u64; 4\], \[u8; 20\]);/pub struct Slot([u8; 20], ruint::aliases::U256);/;P;D;}' \
    -e 's/\&self.1/\&self.0/;s/self.0.iter()/self.1.as_limbs().iter()/;s/offset_of!(Slot, 1)/offset_of!(Slot, 0)/' \
    "$base" >"$out/store.rs"
rustc "${args[@]}" -Ccodegen-units=16 -Clto=thin --crate-type staticlib "$out/store.rs" -o "$out/store/libstore.a"
(cd "$out/store"
 mapfile -t objects < <(ar t libstore.a | grep '^libstore\.store\..*\.rcgu\.o$')
 test "${#objects[@]}" -gt 0
 ar x libstore.a "${objects[@]}")
