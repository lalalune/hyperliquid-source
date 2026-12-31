#!/usr/bin/env bash
set -euo pipefail
out=$(realpath "$1")
packet=$(realpath "$(dirname "$0")")
export CARGO_TARGET_DIR="$out/target"
export CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true CARGO_PROFILE_RELEASE_LTO=thin
common=(+1.95.0 build --locked --release --offline -j2 --target-dir "$out/target" --target x86_64-unknown-linux-gnu)
cargo "${common[@]}" --manifest-path src/net-utils/Cargo.toml --features channels,async-tcp
cargo "${common[@]}" --manifest-path src/node115-listener-prefix/Cargo.toml
cp src/node115-listener-prefix/dispatch.rs "$packet"/worker.rs "$packet"/cases.rs "$out/"
head -147 research/work-items/RE-008-node115-consensus-identity-batch-18/source/messages.rs >"$out/messages.rs"
cd "$out"
deps=target/x86_64-unknown-linux-gnu/release/deps
flags=(+1.95.0 --edition=2024 -O -Coverflow-checks=yes --target=x86_64-unknown-linux-gnu -Cembed-bitcode=yes -Ldependency="$deps" -Ldependency=.)
release=target/x86_64-unknown-linux-gnu/release
tokio=("$deps"/libtokio-*.rlib)
if [[ ${#tokio[@]} != 1 || ! -f "${tokio[0]}" ]];then
    echo "Expected one Tokio rlib in $deps" >&2
    find "$out" -name 'libtokio*' >&2
    exit 1
fi
flags+=(--extern "net_utils=$release/libnet_utils.rlib" --extern "tokio=${tokio[0]}" --extern "node115_listener_prefix=$release/libnode115_listener_prefix.rlib")
rustc "${flags[@]}" --crate-type=rlib -Ccodegen-units=1 messages.rs
flags+=(--extern messages=libmessages.rlib)
rustc "${flags[@]}" --crate-type=rlib -Ccodegen-units=16 worker.rs
echo 'fn main(){std::hint::black_box(worker::start as *const ());}' >main.rs
rustc "${flags[@]}" --extern worker=libworker.rlib -Ccodegen-units=1 -Csave-temps -Clto=thin -Clinker=true main.rs
rustc "${flags[@]}" -Clto=thin --test worker.rs -o replay
./replay --nocapture
