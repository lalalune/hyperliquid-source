#!/usr/bin/env bash
set -eu
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "$1")
mkdir "$out"
echo 'adb52e9ef0beca4a79183eda8304bef9b51247dc1c98f7a84578f3cc4ed1ee25  src/net-utils/Cargo.lock' | sha256sum -c -
CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true CARGO_PROFILE_RELEASE_LTO=thin \
    cargo +1.95.0 build -j4 --release --offline --locked --manifest-path src/net-utils/Cargo.toml \
    --features peer-stream,futures-util/alloc,tcp-client --target-dir "$out/target"
items=research/work-items
sed -n '/^use std::alloc/,/^static ALLOC:/p' "$items/RE-008-node115-consensus-identity-batch-18/source/channels.rs" | sed '/^use tokio/d' >"$out/alloc.rs"
sed -e '/^async fn rpc/,/^}/d' \
    -e 's/Tracked<F>(F, \[u64; 5\])/Tracked<F>([u64; 8], F)/' \
    -e 's/keep(rpc(\[1; 14\]));/let s=Service([0;4],[0;20]); roots(\&s); keep(rpc(\&s,[0;20],[1;5]));black_box(produce as *const ());/' \
    -e 's/queues(rpc(\[2; 14\]));/queues(rpc(\&s,[1;20],[2;5]));/' "$items/RE-008-i3926-rpc-call-5b279e0/request.rs" >"$out/request.rs"
sed -n '/^type Address/,/^fn main()/p' "$items/RE-008-i3926-rpc-producer-5b311b0/produce.rs" | \
    sed -e '/^fn main()/d' -e 's/Call(\[x\[0\]; 433\])/request(x)/' \
        -e '/^async fn rpc/s/) {/) -> Result<(),()> {/' -e '/^    black_box(addr);/a\    Ok(())' \
        -e "s/Vec<Box<impl Future<Output = ()> + 'a>>/Vec<Pin<Box<impl Future<Output = Result<(),()>> + 'a>>>/" \
        -e 's/Box::new(rpc/Box::pin(rpc/' >"$out/produce.rs"
cd "$out"
deps="$out/target/release/deps"
option='_ZN4core3ptr85drop_in_place$LT$core..option..Option$LT$net_utils..tcp..asynchronous..Stream$GT$$GT$17h1c92a4bdb6df58dbE'
args=()
for crate in tokio net_utils futures_util; do
    files=("$deps"/lib"$crate"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$crate=${files[0]}")
done
for v in probe move wider;do
    mkdir "$v"
    cat alloc.rs request.rs produce.rs "$packet/race.rs" >"$v/main.rs"
    case "$v" in
        move) sed -i '/^    if black_box(true)/,/^    }/c\    if addrs.is_none(){ return; }' "$v/main.rs"
              sed -i 's/produce(black_box(Vec::new())/produce(addrs.unwrap()/' "$v/main.rs";;
        wider) sed -i 's/\[u8; 20\]/[u8; 21]/g;s/\[0;20\]/[0;21]/g;s/\[1;20\]/[1;21]/g' "$v/main.rs";;
    esac
    rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=4 \
        -Ldependency="$deps" "${args[@]}" -Cpanic=unwind -Csave-temps -Cllvm-args=-threads=3 \
        "-Cllvm-args=-force-attribute=$option:noinline" -Clto=thin -Cembed-bitcode=yes \
        -Clink-arg=-Wl,--unresolved-symbols=ignore-all --emit=obj,link --out-dir "$v" "$v/main.rs"
done
