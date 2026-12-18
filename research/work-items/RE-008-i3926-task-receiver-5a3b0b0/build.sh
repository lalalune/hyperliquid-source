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
rx='_ZN82_$LT$tokio..sync..mpsc..chan..Rx$LT$T$C$S$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17hdd15eeafe3aa0b91E'
pop='_ZN5tokio4sync4mpsc4list11Rx$LT$T$GT$3pop17h70f4be94ecc0dd4cE'
task='_ZN4core3ptr35drop_in_place$LT$messages..Task$GT$17he0bb7afb6b2602b3E'
read='_ZN4core3ptr101drop_in_place$LT$core..option..Option$LT$tokio..sync..mpsc..block..Read$LT$messages..Task$GT$$GT$$GT$17h0efb72c3d1146a9eE'
for v in probe rotate separate; do
    mkdir "$v"
    cat main.rs "$packet/receiver.rs" >"$v/main.rs"
    options=("-Cllvm-args=-force-attribute=$rx:alwaysinline" "-Cllvm-args=-force-attribute=$pop:noinline"
             "-Cllvm-args=-force-attribute=$task:noinline" "-Cllvm-args=-force-attribute=$read:alwaysinline")
    if test "$v" = separate; then options[0]="-Cllvm-args=-force-attribute=$rx:noinline"; fi
    if test "$v" != rotate; then options+=(-Cllvm-args=-rotation-max-header-size=4); fi
    rustc "${flags[@]}" --extern messages=libmessages.rlib -Csave-temps -Cllvm-args=-threads=3 \
        -Clink-arg=-Wl,--unresolved-symbols=ignore-all --out-dir "$v" --emit=obj,link \
        -Ccodegen-units=4 -Clto=thin -Cllvm-args=-inline-threshold=350 \
        -Cllvm-args=-force-import-all "${options[@]}" "$v/main.rs"
done
