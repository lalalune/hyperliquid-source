#!/bin/bash
# build.sh OUT: the client probe of RE-002-i3929-p01-hyper-fork-client in three source variants,
# each with the pairs of codegen-unit counts (probe, h2) that targets.json needs. Nothing is run.
set -eu
p=research/work-items/RE-002-i3929-p01-hyper-fork-client/harness
n=research/work-items/RE-002-i3929-p01-hyper-fork-near
registry=${CARGO_HOME:-$HOME/.cargo}/registry
src=$(dirname "$(ls -d "$registry"/src/*/hyper-0.14.16 | head -1)")

harness() { # harness DIR VARIANT: plain, tls or generic
    local h=$1
    mkdir -p "$(dirname "$h")"
    cp -R "$p" "$h"
    cp -R "$src/hyper-0.14.16" "$h/hyper-fork"
    cp -R "$src/hyper-tls-0.5.0" "$h/hyper-tls-fork"
    chmod -R u+w "$h"
    patch -s -d "$h/hyper-fork" -p1 < "$p/hyper-fork.patch"
    patch -s -d "$h/hyper-fork" -p1 < "$n/field-order.patch"
    [ "$2" = plain ] && return
    patch -s -d "$h" -p1 < "$n/tls-only-probe.patch"
    [ "$2" = tls ] && return
    # The two TLS entries become generic, and h2's FramedWrite::shutdown stays out of line.
    local archive
    archive=$(ls "$registry"/cache/*/h2-0.3.26.crate | head -1)
    echo "81fe527a889e1532da5c525686d96d4c2e74cdd345badf8dfef9f6b39dd5f5e8  $archive" | sha256sum -c - >&2
    mkdir "$h/h2"
    tar -xf "$archive" --strip-components=1 -C "$h/h2"
    chmod -R u+w "$h/h2"
    sed -i 's/^pub async fn client_\(.*_tls\)(/pub async fn client_\1<T>(/' "$h/src/lib.rs"
    sed -i 's/_tls(/_tls::<()>(/g' "$h/src/main.rs"
    sed -i '/^\[patch.crates-io\]/a h2 = { path = "h2" }' "$h/Cargo.toml"
    sed -i '/^name = "h2"$/,/^dependencies = /{ /^source = /d; /^checksum = /d; }' "$h/Cargo.lock"
    sed -i 's/    pub fn shutdown(/    #[inline(never)] pub fn shutdown(/' "$h/h2/src/codec/framed_write.rs"
}

variant() { # variant OUT NAME PROBE:H2...
    local d=$1/$2 pair
    harness "$d/harness" "$2"
    shift 2
    for pair in "$@"; do
        CARGO_TARGET_DIR=$(realpath "$d") CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps" cargo +1.95.0 build -q \
            --manifest-path "$d/harness/Cargo.toml" --locked --offline --release -j4 \
            --config "profile.release.package.hl_hf_probe.codegen-units=${pair%:*}" \
            --config "profile.release.package.h2.codegen-units=${pair#*:}"
    done
    find "$d/release" -name '*.bc' -delete
}

variant "$1" plain 2:8
variant "$1" tls 9:8 32:8
