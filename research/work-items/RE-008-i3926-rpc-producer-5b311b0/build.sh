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
test "${#tokio[@]}" = 1
for v in probe offset first local; do
    mkdir "$v"
    cat alloc.rs "$packet/produce.rs" >"$v/main.rs"
    flags=(-Clto=thin -Cembed-bitcode=yes)
    case "$v" in
        offset) sed -i 's/Service(\[u64; 4\]/Service([u64; 3]/;s/Service(\[0; 4\]/Service([0; 3]/' "$v/main.rs";;
        first) sed -i '/^ *\.filter(/ { N; s/\(.*\)\n\(.*take(n)\)/\2\n\1/; }' "$v/main.rs";;
        local) flags=();;
    esac
    (cd "$v" && rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes \
        -Ldependency="$deps" --extern tokio="${tokio[0]}" -Cpanic=unwind \
        -Ccodegen-units=4 -Csave-temps -Cllvm-args=-threads=3 "${flags[@]}" \
        -Clink-arg=-Wl,--unresolved-symbols=ignore-all --emit=obj,link main.rs)
done
net=("$deps"/libnet_utils-*.rlib)
test "${#net[@]}" = 1
mkdir chain
# Keep the original request roots and substitute the producer's captures.
cat alloc.rs > chain/main.rs
sed -e '/^async fn rpc/,/^}/d' \
    -e 's/Tracked<F>(F, \[u64; 5\])/Tracked<F>([u64; 8], F)/' \
    -e 's/keep(rpc(\[1; 14\]));/let s=Service([0;4],[0;20]); keep(rpc(\&s,[0;20],[1;5]));black_box(produce as *const ());/' \
    -e 's/queues(rpc(\[2; 14\]));/queues(rpc(\&s,[1;20],[2;5]));/' "$request" >>chain/main.rs
sed -n '/^type Address/,/^fn main()/p' "$packet/produce.rs" | \
    sed 's/Call(\[x\[0\]; 433\])/request(x)/;/^fn main()/d' >>chain/main.rs
option='_ZN4core3ptr85drop_in_place$LT$core..option..Option$LT$net_utils..tcp..asynchronous..Stream$GT$$GT$17h6b5761da7226c6ebE'
rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=4 \
    -Ldependency="$deps" --extern net_utils="${net[0]}" --extern tokio="${tokio[0]}" \
    -Clink-arg=-Wl,--unresolved-symbols=ignore-all --emit=obj,link -Csave-temps \
    "-Cllvm-args=-force-attribute=$option:noinline" \
    -Cllvm-args=-threads=3 -Clto=thin -Cembed-bitcode=yes --out-dir chain chain/main.rs
