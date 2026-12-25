#!/bin/sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
src=$root/research/work-items/RE-011-node115-evm-rpc-identity-batch-4
dir=${1:?usage: build.sh NEW_DIRECTORY}
mkdir "$dir"
mkdir "$dir/src"
cp "$root/src/evm-rpc/src/registration.rs" "$root/src/evm-rpc/src/method_router.rs" "$src/harness.rs" "$dir/src/"
cargo +1.95.0 build --release --lib --offline --locked --manifest-path "$src/Cargo.toml" --target-dir "$dir/regdeps"
deps=$dir/regdeps/release/deps
cd "$dir/src"
rustc +1.95.0 --edition=2021 -O -C overflow-checks=yes -C codegen-units=1 --crate-name model \
  -L "dependency=$deps" --extern "tikv_jemallocator=$(ls "$deps"/libtikv_jemallocator-*.rlib)" \
  --extern "support=$dir/regdeps/release/libsupport.rlib" -C lto=thin -C save-temps harness.rs -o modelbin
cd "$root"
mkdir "$dir/out"
python3 "$here/extract.py" "$dir/src/modelbin.model*.rcgu.o" "$dir/out" $(cat "$here/addresses.txt")
