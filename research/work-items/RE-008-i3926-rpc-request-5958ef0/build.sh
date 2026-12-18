#!/usr/bin/env bash
set -eu
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "$1")
source_dir=research/work-items/RE-008-node115-consensus-identity-batch-18/source
mkdir "$out"
echo "adb52e9ef0beca4a79183eda8304bef9b51247dc1c98f7a84578f3cc4ed1ee25  src/net-utils/Cargo.lock" | sha256sum -c -
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true CARGO_PROFILE_RELEASE_LTO=thin \
    cargo +1.95.0 build -j4 --release --offline --locked --manifest-path src/net-utils/Cargo.toml \
    --features channels,tcp-client --target-dir "$out/target"
sed -n '/^use std::alloc/,/^static ALLOC:/p' "$source_dir/channels.rs" | sed '/^use tokio/d' >"$out/alloc.rs"
request=$(realpath research/work-items/RE-008-i3926-rpc-call-5b279e0/request.rs)
cd "$out"
deps="$out/target/release/deps"
tokio=("$deps"/libtokio-*.rlib)
net=("$deps"/libnet_utils-*.rlib)
test "${#tokio[@]}" = 1 && test "${#net[@]}" = 1
client='_ZN4core3ptr51drop_in_place$LT$net_utils..tcp..client..Client$GT$17h12d275cfa690a15bE'
for v in probe extra longer; do
    mkdir "$v"
    cat alloc.rs "$request" | sed 's/Option<Stream>/(String, Client)/' >"$v/main.rs"
    units=2
    case "$v" in
        extra) units=4;;
        longer) sed -i 's/; 80\]/; 88]/' "$v/main.rs";;
    esac
    rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units="$units" \
        -Ldependency="$deps" --extern net_utils="${net[0]}" --extern tokio="${tokio[0]}" \
        -Clink-arg=-Wl,--unresolved-symbols=ignore-all --emit=obj,link -Csave-temps \
        "-Cllvm-args=-force-attribute=$client:noinline" \
        -Cllvm-args=-inline-threshold=225 --out-dir "$v" "$v/main.rs"
done
