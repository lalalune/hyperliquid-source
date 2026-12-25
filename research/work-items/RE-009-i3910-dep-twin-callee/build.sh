#!/usr/bin/env bash
# Run only on x86-64 Linux. The test program is compiled from collector.rs.
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$packet/../../.." && pwd)
out=${1:?new scratch directory}
mkdir "$out"
out=$(cd "$out" && pwd)
cd "$out"
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0
export CC=gcc-13 RUSTFLAGS="-Cembed-bitcode=yes -Coverflow-checks=yes"
unset CARGO_ENCODED_RUSTFLAGS
rustc +1.95.0 -Vv
cargo +1.95.0 -V
"$CC" --version | head -n 1
# Copy the EVM owner's actual dependency manifest to keep its older lock
# unchanged. Cargo resolves today's node115-db path graph in this scratch.
items=research/work-items
f=$items/RE-009-i3910-evm-hub-owners
mkdir -p "$f"/{owner,registry}
cp "$repo/$f"/{Cargo.toml,Cargo.lock,lib.rs,main.rs} "$f/"
cp "$repo/$f"/owner/{Cargo.toml,owner.rs} "$f/owner/"
cp "$repo/$f/registry/Cargo.toml" "$f/registry/"
ln -s "$repo/src" src
ln -s "$repo/$items/RE-009-node115-owned-dir-lifetime" "$items/"
cargo +1.95.0 metadata --offline --format-version=1 --filter-platform x86_64-unknown-linux-gnu \
    --manifest-path "$f/Cargo.toml" > metadata.json
echo "ec9307d1c384d93c75d7d4b74fa31e324f2e0d8d553af641d022d2c6e41231d9  $f/Cargo.lock" | sha256sum -c -
cargo +1.95.0 build --offline --release --locked -j1 --manifest-path "$f/Cargo.toml" \
    --target-dir "$out/deps" --lib
d=$out/deps/release/deps
jem=("$d"/libtikv_jemallocator-*.rlib)
db=("$d"/libnode115_db-*.rlib)
test "${#jem[@]}" -eq 1 && test "${#db[@]}" -eq 1
args=(+1.95.0 --edition=2021 -O -Coverflow-checks=yes -Clto=thin -Cllvm-args=-threads=1
      -L dependency="$d" --extern tikv_jemallocator="${jem[0]}"
      --extern node115_db="${db[0]}" --crate-name trial "$packet/collector.rs")
compile() {
    local name=$1
    shift
    mkdir "$name"
    (
        cd "$name"
        rustc "${args[@]}" "$@" --crate-type=staticlib -o run.a
        mapfile -t names < <(ar t run.a | grep -E '^run\.trial\..*rcgu.o$')
        test "${#names[@]}" -gt 0
        ar x run.a "${names[@]}"
        rm run.a
    )
}
compile objects -Ccodegen-units=16
compile control -Ccodegen-units=1 --cfg counterexample
rustc "${args[@]}" -Ccodegen-units=16 --test -o check
./check --test-threads=1
