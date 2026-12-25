#!/usr/bin/env bash
# Run from the repository root. Build only the wave6 harness, with a no-op linker.
set -euo pipefail
p=research/work-items/RE-002-node115-i11364-pair-a
src=research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave6/harness
export TMPDIR="$PWD/work/i11364-pair-a"
mkdir -p "$TMPDIR"
export CARGO_TARGET_DIR="$TMPDIR/build" CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0
export JEMALLOC_OVERRIDE="${JEMALLOC_OVERRIDE:-/usr/lib/libjemalloc.so}"
test -f "$JEMALLOC_OVERRIDE"
export RUSTFLAGS='-C save-temps --cap-lints allow -C linker=/usr/bin/true'
h=$(mktemp -d "$TMPDIR/harness.XXXXXX")
cp -r "$src"/{Cargo.lock,Cargo.toml,src,dep,dep_box} "$h/"
printf '\n[profile.release.package.dep]\ncodegen-units = 1\n' >> "$h/Cargo.toml"
sed -i 's/ArcPayloadC(pub \[u64; 6\])/ArcPayloadC(pub Vec<u8>)/' "$h/dep/src/lib.rs"
cat "$p/probe.rs" >> "$h/dep/src/lib.rs"
sed -i -e 's/ArcPayloadC(\[4; 6\])/ArcPayloadC(vec![4; 6])/' \
    -e '/black_box(touch_arc_c as/a\    black_box(dep::hold_both as *const () as usize);' "$h/src/main.rs"
for run in pair1 pair2; do
    cargo +1.95.0 rustc --frozen --manifest-path "$h/Cargo.toml" --release -j1 \
        --target x86_64-unknown-linux-gnu -- -Cextra-filename=-"$run"
done
cargo +1.95.0 rustc --frozen --config profile.release.package.dep.codegen-units=16 \
    --manifest-path "$h/Cargo.toml" --release -j1 --target x86_64-unknown-linux-gnu \
    -- -Cextra-filename=-split
