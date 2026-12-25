#!/usr/bin/env bash
# Rebuild the Pooled<PoolClient<Body>> drop glue under five partition configurations and compare
# each with #115 FDE 0x2a9a390..0x2a9a9d0. Static only: the target is read, never executed.
# usage: study.sh [workdir]   (default work/pooled-drop-study; ~2 min per config)
set -eu
p=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$p/../../.." && pwd)
w=${1:-$root/work/pooled-drop-study}
cg17=$root/research/work-items/RE-002-i3922-hyper-fork-cg17-extras/harness
lockbase=$cg17/Cargo.lock
rm -rf "$w/h"; mkdir -p "$w"
cp -r "$p/harness" "$w/h"
cp "$lockbase" "$w/h/Cargo.lock"
cp "$cg17/hyper-fork.patch" "$w/h/"
# Same fork emulation as the cg17 packet: registry sources of hyper 0.14.16 / hyper-tls 0.5.0 plus its patch.
src=$(ls -d "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/hyper-0.14.16 | head -1)/..
(cd "$w/h" && cp -r "$src/hyper-0.14.16" hyper-fork && cp -r "$src/hyper-tls-0.5.0" hyper-tls-fork &&
 chmod -R u+w hyper-fork hyper-tls-fork &&
 rm -f hyper-fork/Cargo.lock hyper-fork/.cargo-ok hyper-fork/Cargo.toml.orig hyper-fork/.cargo_vcs_info.json \
       hyper-tls-fork/Cargo.lock hyper-tls-fork/.cargo-ok hyper-tls-fork/Cargo.toml.orig hyper-tls-fork/.cargo_vcs_info.json &&
 (cd hyper-fork && patch -s -p1 < ../hyper-fork.patch))
run() {  # name incremental(0/1) codegen-units filler
    local name=$1 inc=$2 cgu=$3 fill=$4 h=$w/h
    cp "$p/harness/pc/src/lib.rs" "$h/pc/src/lib.rs"
    python3 "$p/filler.py" "$h/pc/src/lib.rs" "$fill"
    sed -i '/^\[profile.release.package.pc\]/,$d' "$h/Cargo.toml"
    printf '[profile.release.package.pc]\ncodegen-units = %s\n' "$cgu" >> "$h/Cargo.toml"
    [ "$inc" = 1 ] && echo 'incremental = true' >> "$h/Cargo.toml"
    rm -rf "$w/t/release/deps"/hl_hf_probe-* "$w/t/release/deps"/*pc-* "$w/t/release/incremental"/pc-*
    (cd "$h" && CARGO_TARGET_DIR="$w/t" RUSTFLAGS="-C save-temps" CARGO_BUILD_JOBS=8 \
        cargo +1.95.0 build --release --offline -q 2>/dev/null)
    echo "== $name: pc incremental=$inc codegen-units=$cgu filler=$fill; Cargo.lock $(sha256sum "$h/Cargo.lock" | cut -c1-64)"
    python3 "$p/compare.py" "$w/t/release/deps"
}
run A 0 1 none
run B 0 17 none
run C 0 2 boxed
run D 1 4 none
run E 1 2 module
