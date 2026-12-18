#!/usr/bin/env bash
# From the repository root, with dependencies cached. Only compile the probes.
set -eu
h=research/work-items/RE-002-i3929-hyper-fork-tls-tracing-log-census/harness
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
for copy in "$@"; do
    case $copy in a|b) ;; *) exit 1;; esac
    src=work/i15src-$copy
    out=work/h$copy
    test ! -e "$src"
    cp -R "$h" "$src"
    cache=${CARGO_HOME:-$HOME/.cargo}/registry/src
    cp -R "$cache"/index.crates.io-*/native-tls-0.2.18 "$src/native-tls"
    printf '\n[patch.crates-io]\nnative-tls = { path = "native-tls" }\n' >> "$src/Cargo.toml"
    cargo +1.95.0 update --manifest-path "$src/Cargo.toml" --offline -p native-tls --precise 0.2.18
    for mode in baseline gated; do
        if test "$mode" = gated; then
            sed -i -E '/^ *(Error::)?AlpnTooLong(,| =>)/i\            #[cfg(any(feature = "alpn", feature = "alpn-accept"))]' "$src/native-tls/src/imp/openssl.rs"
        fi
        cargo +1.95.0 build --manifest-path "$src/Cargo.toml" --release --locked --offline \
            --features hyper/stream --target-dir "$out" --config 'profile.release.package.hl_hf_probe.codegen-units=2'
        dest=work/i15-$copy-$mode
        mkdir "$dest"
        cp "$out"/release/deps/hl_hf_probe-7ace379eee95987c.hl_hf_probe.*.rcgu.o "$dest"
        cp "$src/native-tls/src/imp/openssl.rs" "$dest"
        cp "$src/Cargo.lock" "$dest"
    done
done
