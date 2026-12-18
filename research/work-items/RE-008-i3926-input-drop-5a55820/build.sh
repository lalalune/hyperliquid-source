#!/usr/bin/env bash
set -eu
packet=$(realpath research/work-items/RE-008-i3926-links-drop-5a3abe0)
source_dir=$(realpath research/work-items/RE-008-node115-consensus-identity-batch-18/source)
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
# MIT layout definitions through Outputs, before the separate release users.
head -191 "$source_dir/messages.rs" >messages.rs
cat "$packet/network.rs" >>messages.rs
sed '1d; /^type Receiver/,$d' "$source_dir/channels.rs" >prefix.rs
rustc "${flags[@]}" --crate-type rlib -Ccodegen-units=1 -Cembed-bitcode=yes messages.rs
echo 'fn main() { node::run() }' >main.rs
cat prefix.rs "$packet/forward.rs" >node.rs
chan='_ZN84_$LT$tokio..sync..mpsc..chan..Chan$LT$T$C$S$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17he588f7846891f247E'
for variant in probe automatic limited; do
    mkdir "$variant"
    imports=()
    inline=()
    if test "$variant" != limited; then
        imports=(-Cllvm-args=-force-import-all)
    fi
    if test "$variant" = probe; then
        inline=("-Cllvm-args=-force-attribute=$chan:alwaysinline")
    fi
    rustc "${flags[@]}" "${inline[@]}" -Ccodegen-units=4 -Cllvm-args=-inline-threshold=150 \
        --extern messages=libmessages.rlib -Cembed-bitcode=yes --crate-type=rlib node.rs
    # Full import requests external definitions too. Preserve the diagnostics.
    rustc "${flags[@]}" -Ldependency=. -Ccodegen-units=1 --extern node=libnode.rlib \
        -Clink-arg=-Wl,--unresolved-symbols=ignore-all -Cllvm-args=-inline-threshold=225 \
        -Cllvm-args=-import-instr-limit=600 "${imports[@]}" "${inline[@]}" -Csave-temps -Clto=thin \
        --out-dir "$variant" main.rs 2>"$variant/import.log" || {
            tail -30 "$variant/import.log" >&2
            exit 1
        }
    test -s "$variant/main"
done
