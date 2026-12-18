#!/usr/bin/env bash
set -eu
packet=$(realpath "$(dirname "$0")")
src=$(realpath research/work-items/RE-008-node115-consensus-identity-batch-17/source)
out=$(realpath -m "$1")
mkdir "$out"
echo 'adb52e9ef0beca4a79183eda8304bef9b51247dc1c98f7a84578f3cc4ed1ee25  src/net-utils/Cargo.lock' | sha256sum -c -
CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true CARGO_PROFILE_RELEASE_LTO=thin \
    cargo +1.95.0 build -j4 --release --offline --locked --manifest-path src/net-utils/Cargo.toml \
    --features channels --target-dir "$out/target"
cd "$out"
deps="$out/target/release/deps"
tokio=("$deps"/libtokio-*.rlib)
test "${#tokio[@]}" = 1
flags=(+1.95.0 --edition=2021 -Copt-level=3 -Cembed-bitcode=yes -Coverflow-checks=yes -Cpanic=unwind
       -Ldependency="$deps" --extern tokio="${tokio[0]}")
rustc "${flags[@]}" --crate-type rlib -Ccodegen-units=1 "$src/messages.rs"
sed -n '1,/^static ALLOC:/p' "$src/channels.rs" >main.rs
for v in probe default whole; do
    mkdir "$v"
    cat main.rs "$packet/server.rs" >"$v/server.rs"
    imports=(-Cllvm-args=-force-import-all)
    case "$v" in
        default) imports=();;
        whole) sed -i 's/\&input.end, \&input.counter, \&input.name/\&input/' "$v/server.rs";;
    esac
    rustc "${flags[@]}" --extern messages=libmessages.rlib -Csave-temps -Cllvm-args=-threads=3 \
        -Clink-arg=-Wl,--unresolved-symbols=ignore-all --out-dir "$v" --emit=obj,link \
        -Ccodegen-units=4 -Clto=thin -Cllvm-args=-inline-threshold=50 "${imports[@]}" "$v/server.rs"
done
