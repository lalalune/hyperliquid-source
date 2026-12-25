#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
h=research/work-items/RE-002-i3929-hyper-fork-tls-tracing-log-census/harness
export CARGO_BUILD_JOBS=5 RUSTFLAGS='-C save-temps'
for pass in a b; do
    root=work/tls-shutdown-115/$pass
    mkdir -p "$root/src"
    cp "$p/Cargo.lock" "$h/Cargo.toml" "$root/"
    cp "$h"/src/{lib,main}.rs "$root/src/"
    cargo +1.95.0 build --lib --release --offline --locked --features hyper/stream \
        --manifest-path "$root/Cargo.toml" --target-dir "$root/target"
    dep=$root/target/release/deps
    flags=(--edition=2021 -L "dependency=$dep" -Copt-level=3 -Coverflow-checks=yes)
    for name in hyper hyper_tls tokio openssl tikv_jemallocator tokio_native_tls; do
        libs=("$dep"/lib"$name"-*.rlib)
        test "${#libs[@]}" = 1
        flags+=(--extern "$name=${libs[0]}")
    done
    for mode in split control; do
        d=$root/$mode
        src=work/tls-shutdown-115/src/$mode
        mkdir -p "$d" "$src"
        cp "$root/src/lib.rs" "$src/library.rs"
        sed 's/hl_hf_probe::/stream::/g' "$root/src/main.rs" > "$src/main.rs"
        extra=()
        if test "$mode" = split; then
            cp "$p/conversion.rs" "$src/"
            rustc +1.95.0 "${flags[@]}" --crate-name conversion --crate-type rlib -Cembed-bitcode=yes \
                -Ccodegen-units=1 --out-dir "$d" "$src/conversion.rs"
            echo 'pub use conversion::retain;' >> "$src/library.rs"
            sed -i '/fn main() {/a\    stream::retain();' "$src/main.rs"
            extra=(--extern "conversion=$d/libconversion.rlib")
        fi
        rustc +1.95.0 "${flags[@]}" --crate-name stream --crate-type rlib -Cembed-bitcode=yes \
            -Ccodegen-units=16 "${extra[@]}" --out-dir "$d" "$src/library.rs"
        rustc +1.95.0 "${flags[@]}" --crate-name driver -Ccodegen-units=16 -Csave-temps \
            -Clto=thin -L "dependency=$d" --extern "stream=$d/libstream.rlib" --out-dir "$d" "$src/main.rs"
    done
done
