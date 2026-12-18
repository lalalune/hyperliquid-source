#!/usr/bin/env bash
set -eu
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "$1")
source_dir=$(realpath research/work-items/RE-008-node115-consensus-identity-batch-18/source)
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
cat "$packet/../RE-008-i3926-links-drop-5a3abe0/network.rs" >>messages.rs
sed '1d; /^type Receiver/,$d' "$source_dir/channels.rs" >prefix.rs
echo 'fn main() { node::run() }' >main.rs
chrono=("$deps"/libchrono-*.rlib)
test "${#chrono[@]}" = 1
for variant in default imported probe wide; do
    extra=()
    import=()
    if test "$variant" != default; then
        import=(-Cllvm-args=-force-import-all)
    fi
    if test "$variant" = probe || test "$variant" = wide; then
        extra=(-Cllvm-args=-disable-nounwind-inference)
    fi
    rustc "${flags[@]}" "${extra[@]}" --crate-type rlib -Ccodegen-units=1 -Cembed-bitcode=yes messages.rs
    mkdir "$variant"
    cat prefix.rs "$packet/send.rs" >node.rs
    if test "$variant" = wide; then
        sed -i '/^    stamp: NaiveDateTime,/a\    sequence: u64,' node.rs
        sed -i 's/Timed { stamp, bytes }/Timed { stamp, sequence: 0, bytes }/' node.rs
    fi
    rustc "${flags[@]}" "${extra[@]}" -Ccodegen-units=4 --extern messages=libmessages.rlib --extern chrono="${chrono[0]}" \
        -Cembed-bitcode=yes --crate-type=rlib node.rs
    rustc "${flags[@]}" "${import[@]}" "${extra[@]}" -Ldependency=. -Ccodegen-units=1 --extern node=libnode.rlib \
        -Clink-arg=-Wl,--unresolved-symbols=ignore-all -Cllvm-args=-inline-threshold=225 \
        -Csave-temps -Clto=thin --out-dir "$variant" main.rs
done
