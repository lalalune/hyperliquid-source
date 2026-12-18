#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
base=research/work-items/RE-004-node115-spot
out=$(mktemp -d work/removal.XXXXXXXX)
h="$out/model/harness"
mkdir "$out/model"
cp -R "$base-twap-compiled/harness" "$out/model/"
sed -i 's/edition = "2021"/edition = "2024"/' "$h/Cargo.toml"
cp "$p/removal.rs" "$h/src/lib.rs"
cp src/node115-base/src/l1_map.rs "$h/src/l1_map.rs"
patch -s --batch -F0 "$h/src/l1_map.rs" <"$p/map.patch"
echo 'fn main() { twap_views::anchor(); }' >"$h/probe/main.rs"
vectors=src/node115-spot-scalar-conversions/tests/first_store_vectors
sha256sum artifacts/node/115/hl-node src/node115-base/src/l1_map.rs "$vectors".{rs,tsv} \
    "$base-twap-compiled/compare.py" "$base-twap-placement/census.py" "$base-signal/compare.py"
(cd "$h" && sha256sum Cargo.{toml,lock} src/{lib,l1_map}.rs probe/main.rs)
rustc +1.95.0 -Vv
python3 -c 'import platform, capstone, elftools; print(platform.python_version(), capstone.__version__, elftools.__version__)'
export RUSTFLAGS="-Csave-temps -Awarnings"
args=(--offline --locked -j4 -q --release --target x86_64-unknown-linux-gnu --manifest-path "$h/Cargo.toml")
for pass in a b; do
    dst="$out/$pass"
    cargo +1.95.0 build "${args[@]}" --target-dir "$dst"
    deps="$dst/x86_64-unknown-linux-gnu/release/deps"
    python3 -B "$p/census.py" "$deps" "$@"
    set --
done
for obj in "$out/a/x86_64-unknown-linux-gnu/release/deps"/view_probe*twap_views*rcgu.o.rcgu.o; do
    cmp "$obj" "$deps/${obj##*/}"
done
echo 'Two identical twap_views object sets'
cp "$vectors".{rs,tsv} "$h/src/"
patch -s --batch -F0 "$h/src/first_store_vectors.rs" <"$p/vectors.patch"
printf '\n#[cfg(test)]\nmod first_store_vectors;\n' >>"$h/src/lib.rs"
cargo +1.95.0 test "${args[@]}" --lib --target-dir "$dst" -- first_store_vectors --test-threads=1 --nocapture
echo 'Completed both object checks and Rust tests'
