#!/usr/bin/env bash
set -eu
packet=$(realpath "$(dirname "$0")")
source_dir=$(realpath research/work-items/RE-008-node115-consensus-identity-batch-20/source)
out=$(realpath -m "$1")
mkdir "$out"
echo "adb52e9ef0beca4a79183eda8304bef9b51247dc1c98f7a84578f3cc4ed1ee25  src/net-utils/Cargo.lock" | sha256sum -c -
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true CARGO_PROFILE_RELEASE_LTO=thin \
    cargo +1.95.0 build -j4 --release --offline --locked --manifest-path src/net-utils/Cargo.toml \
    --features channels --target-dir "$out/target"
cd "$out"
deps=target/release/deps
tokio=("$deps"/libtokio-*.rlib)
test "${#tokio[@]}" = 1
flags=(+1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ldependency="$deps" --extern tokio="${tokio[0]}")
cat "$source_dir/messages.rs" "$packet/network.rs" >messages.rs
# Test source field order separately from the resulting in-memory order.
sed -i '/pub struct Addressed {/,/^}/ { /pub message: Message,/d; /pub from: Address,/a\    pub message: Message,
}' messages.rs
sed '/^pub mod network/,$d; /use std::panic::Location;/d' "$source_dir/node.rs" >prefix.rs
poll='-Cllvm-args=-force-attribute=_ZN87_$LT$core..future..poll_fn..PollFn$LT$F$GT$$u20$as$u20$core..future..future..Future$GT$4poll17h9b1065805ddd423dE:alwaysinline'
recv='-Cllvm-args=-force-attribute=_ZN5tokio4sync4mpsc4chan15Rx$LT$T$C$S$GT$4recv17h0663100406166349E:alwaysinline'
rustc "${flags[@]}" --crate-type rlib "$poll" -Ccodegen-units=1 -Cembed-bitcode=yes messages.rs
echo 'fn main(){node::run()}' >main.rs
for variant in probe control; do
    mkdir "$variant"
    cat prefix.rs "$packet/forward.rs" >node.rs
    if test "$variant" = control; then
        # Remove only the separate boxed buffer disposal user.
        sed -i '/black_box(clean as fn/d; /^pub fn clean(/,$d' node.rs
        sed -i '$d' node.rs
    fi
    rustc "${flags[@]}" "$poll" -Ccodegen-units=4 --extern messages=libmessages.rlib \
        -Cembed-bitcode=yes --crate-type=rlib "$recv" node.rs
    rustc "${flags[@]}" -Ldependency=. "$poll" -Ccodegen-units=1 --extern node=libnode.rlib \
        -Clink-arg=-Wl,--unresolved-symbols=ignore-all -Cllvm-args=-force-import-all \
        -Cllvm-args=-import-instr-limit=600 "$recv" -Cllvm-args=-inline-threshold=225 \
        -Csave-temps -Clto=thin --out-dir "$variant" main.rs
done
