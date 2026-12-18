#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
prior=research/work-items/RE-004-node115-spot-batch-linked
sort=research/work-items/RE-004-node115-spot-slot-collection/sort.rs
src=research/work-items/RE-004-node115-spot-iterator-compiled/probe.rs
model=research/work-items/RE-004-node115-pair-indices/harness
index=research/work-items/RE-006-i3915-orderbook-orig-size
mkdir -p work
out=$(mktemp -d work/linked-owner.XXXXXXXX)
rustc +1.95.0 -Vv
sha256sum "$model"/{Cargo.toml,Cargo.lock,bin/Cargo.toml} "$src" "$index"/{Cargo.toml,Cargo.lock,lib.rs}
sha256sum "$sort" "$prior"/{linked.rs,index.patch,verify.py}
(cd "$p" && sha256sum roots.patch owner.patch)
unset RUSTFLAGS
cargo +1.95.0 build --offline --locked -j4 --release --target x86_64-unknown-linux-gnu \
    --manifest-path "$model/Cargo.toml" --target-dir "$out/target"
CARGO_PROFILE_RELEASE_LTO=thin cargo +1.95.0 build --offline --locked -j4 --release \
    --manifest-path "$index/Cargo.toml" --target-dir "$out/index"
d="$out/target/x86_64-unknown-linux-gnu/release/deps"
j="$out/index/release/deps"
jem=("$d"/libtikv_jemallocator-*.rlib)
ix=("$j"/libindexmap-*.rlib)
test "${#jem[@]}" = 1
test "${#ix[@]}" = 1
rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes --crate-type=rlib -Cembed-bitcode=yes -Ccodegen-units=4 "$sort" --out-dir "$out"
flags=(--extern sort="$out/libsort.rlib" --remap-path-prefix="$out"=spot-batch --edition=2021 -Copt-level=3 -Ccodegen-units=3 -Coverflow-checks=on
       -Ldependency="$d" --extern tikv_jemallocator="${jem[0]}"
       -Ldependency="$j" --extern indexmap="${ix[0]}")
sed '1,2d; /^fn main()/,/^}/d' "$src" >"$out/base.rs"
patch --batch -s -F0 -o "$out/index.rs" "$out/base.rs" <"$prior/index.patch"
patch --batch -s -F0 -o "$out/source.rs" "$out/index.rs" <"$p/owner.patch"
patch --batch -s -F0 -o "$out/linked.rs" "$prior/linked.rs" <"$p/roots.patch"
rustfmt +1.95.0 --edition 2021 --check "$out/source.rs" "$out/linked.rs"
(cd "$out" && sha256sum source.rs linked.rs)
rustc +1.95.0 "${flags[@]}" --test "$out/linked.rs" -o "$out/tests"
"$out/tests" --test-threads=1
for pass in a b changed; do
    mkdir "$out/$pass"
    if [[ $pass == changed ]]; then
        sed -i 's/r.skip != 1/r.skip != 0/' "$out/source.rs"
    fi
    rustc +1.95.0 "${flags[@]}" -Clto=thin -Csave-temps -Cllvm-args=-threads=2 \
        -Cllvm-args=-inline-threshold=225 -Cllvm-args=-inlinehint-threshold=480 \
        -Cllvm-args=-inlinecold-threshold=0 --out-dir "$out/$pass" "$out/linked.rs"
done
python3 -B "$p/verify.py" "$out" "$@"
