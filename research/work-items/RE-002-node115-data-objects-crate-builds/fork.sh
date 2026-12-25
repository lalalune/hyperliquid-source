#!/usr/bin/env bash
# fork.sh OUT all|tls|https|axum UNITS...: the four harnesses of RE-002-node115-hyper-h2-instances, once per unit count of the driver crate.
# The objects of the driver are left in OUT/o/<units>.
set -eu
out=$(realpath "$1") kind=$2 items=$PWD/research/work-items
shift 2
s=$out/s
case $kind in
axum) cp -r "$items/RE-002-node115-hyper-h2-instances/harness/axum" "$s" ;;
https) cp -r "$items/RE-002-node115-h2-vendor-hyper-single-io/harness/https-client" "$s" ;;
*)
    cp -r "$items/RE-002-i3929-p01-hyper-fork-client/harness" "$s"
    reg=$(dirname "$(ls -d "$CARGO_HOME"/registry/src/*/hyper-0.14.16 | head -1)")
    cp -rL "$reg/hyper-0.14.16" "$s/hyper-fork"
    cp -rL "$reg/hyper-tls-0.5.0" "$s/hyper-tls-fork"
    chmod -R u+w "$s"
    rm -f "$s"/hyper-*/Cargo.lock "$s"/hyper-*/.cargo-ok
    patch -s -d "$s/hyper-fork" -p1 < "$s/hyper-fork.patch"
    patch -s -d "$s/hyper-fork" -p1 < "$items/RE-002-node115-hyper-h2-instances/harness/buf-lines.patch"
    [ "$kind" = all ] || patch -s -d "$s" -p1 < "$items/RE-002-i3929-p01-hyper-fork-near/tls-only-probe.patch"
    ;;
esac
name=$(sed -n 's/^name = "\(.*\)"/\1/p' "$s/Cargo.toml" | head -1)
export CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps"
for n in "$@"; do
    rm -f "$out"/t/release/deps/"$name"-*
    cargo +1.95.0 build -q --release --offline --locked --manifest-path "$s/Cargo.toml" --target-dir "$out/t" --config "profile.release.package.$name.codegen-units=$n"
    mkdir -p "$out/o/$n"
    mv "$out"/t/release/deps/"$name"-*.rcgu.o "$out/o/$n/"
done
