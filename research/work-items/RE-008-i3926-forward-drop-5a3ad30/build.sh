#!/usr/bin/env bash
set -eu
packet=$(realpath "$(dirname "$0")")
source_dir=$(realpath research/work-items/RE-008-node115-consensus-identity-batch-20/source)
out=$(realpath -m "$1")
mkdir "$out"
echo "adb52e9ef0beca4a79183eda8304bef9b51247dc1c98f7a84578f3cc4ed1ee25  src/net-utils/Cargo.lock" | sha256sum -c -
CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true CARGO_PROFILE_RELEASE_LTO=thin \
    cargo +1.95.0 build -j4 --release --offline --locked --manifest-path src/net-utils/Cargo.toml \
    --features channels --target-dir "$out/target"
cd "$out"
deps=target/release/deps
tokio=("$deps"/libtokio-*.rlib)
test "${#tokio[@]}" = 1
flags=(+1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ldependency="$deps" --extern tokio="${tokio[0]}")
cat "$source_dir/messages.rs" "$packet/network.rs" >messages.rs
# Reuse only the allocator and counted sender from the MIT peer sender model.
sed '1,2d; /^pub mod network/,$d' "$source_dir/node.rs" >prefix.rs
rustc "${flags[@]}" --crate-type rlib -Ccodegen-units=1 -Cembed-bitcode=yes messages.rs
echo 'fn main() { node::run() }' >main.rs
for variant in probe longer; do
    mkdir "$variant"
    cat prefix.rs "$packet/forward.rs" >node.rs
    if test "$variant" = longer; then
        sed -i 's/_extra: \[u64; 2\]/_extra: [u64; 3]/' node.rs
    fi
    rustc "${flags[@]}" -Ccodegen-units=4 --extern messages=libmessages.rlib -Cembed-bitcode=yes --crate-type=rlib node.rs
    # Keep the prelink objects. Nothing produced here is run.
    rustc "${flags[@]}" -Ldependency=. -Ccodegen-units=1 --extern node=libnode.rlib \
        -Clink-arg=-Wl,--unresolved-symbols=ignore-all -Cllvm-args=-inline-threshold=225 \
        -Csave-temps -Clto=thin --out-dir "$variant" main.rs
done
