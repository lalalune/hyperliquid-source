#!/usr/bin/env bash
# From repository root. No link or execution of the probe.
set -euo pipefail
p=research/work-items/RE-005-node115-i3912-pair-a
w=work/i3912-pair-a
mkdir -p "$w"
export TMPDIR="$PWD/$w" CARGO_HOME="$PWD/$w/cargo" CARGO_TARGET_DIR="$PWD/$w/target"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
triple=x86_64-unknown-linux-gnu
h=research/work-items/RE-010-alt-action-serializers/harness
vendor=src/node-runtime/vendor/serde_json-1.0.154
sha256sum "$h"/Cargo.{toml,lock} "$vendor/src/ser.rs" "$p"/{probe,variant}.rs
RUSTFLAGS=-Cembed-bitcode=yes cargo +1.95.0 build -q --frozen --release -j1 \
    --target "$triple" --manifest-path "$h/Cargo.toml" -p serde_json
dep="$CARGO_TARGET_DIR/$triple/release/deps"
flags=(--edition=2021 --target "$triple" -O -Coverflow-checks=yes -L "dependency=$dep")
args=()
for name in itoa memchr serde_core zmij; do
    libs=("$dep"/lib"$name"-*.rlib)
    test "${#libs[@]}" = 1
    args+=(--extern "$name=${libs[0]}")
done
for run in a b; do
    out=$w/$run
    mkdir -p "$out/src"
    cp -R "$vendor/src/." "$out/src/"
    # Keep all diagnostic line numbers. The remap is the literal in the #115 ELF.
    sed -i 's/^fn format_escaped_str_contents</#[inline(never)] fn format_escaped_str_contents</;s/^fn format_escaped_str</#[inline(always)] fn format_escaped_str</;232s/inline/inline(always)/' "$out/src/ser.rs"
    printf '\n' >> "$out/src/ser.rs"
    cat "$p/variant.rs" >> "$out/src/ser.rs"
    sha256sum "$out/src/ser.rs"
    rustc +1.95.0 "${flags[@]}" --crate-name serde_json --crate-type rlib \
        --remap-path-prefix="$out=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json" \
        --cfg 'fast_arithmetic="64"' --cfg 'feature="std"' --cfg 'feature="default"' \
        --cfg 'feature="raw_value"' --cfg 'feature="unbounded_depth"' \
        -Ccodegen-units=1 -Cembed-bitcode=yes "${args[@]}" --out-dir "$out" "$out/src/lib.rs"
    rustc +1.95.0 "${flags[@]}" --crate-name trailing_px -Clto=thin -Csave-temps \
        -Clinker=true -Ccodegen-units=4 -Cllvm-args=-threads=1 \
        --extern "serde_json=$out/libserde_json.rlib" --out-dir "$out" "$p/probe.rs"
    nm -S --radix=d -C "$out"/trailing_px.trail*.rcgu.o | grep -E '[Tt] .*::(write_text|do_reserve_and_handle|format_escaped_str_contents)$'
done
