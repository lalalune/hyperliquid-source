#!/usr/bin/env bash
# Build real post-ThinLTO objects. No target program or generated driver is run.
set -euo pipefail
d=$1
mkdir -p "$d"
d=$(cd "$d" && pwd)
p=$(cd "$(dirname "$0")" && pwd)
w=research/work-items
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 RAYON_NUM_THREADS=1
export TMPDIR="$d" CARGO_TARGET_DIR="$d/target"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
cargo +1.95.0 build --release --offline --locked -j1 \
  --manifest-path "$w/RE-009-node115-restore-directory-copy/Cargo.toml" --lib
deps="$d/target/release/deps"
bash "$w/RE-001-node115-foundation-paths/build.sh" "$d/paths" "$deps"
flags=(--edition=2024 -C opt-level=3 -C codegen-units=8 -C lto=thin
       -C overflow-checks=yes -C save-temps -L "dependency=$deps"
       --extern "anyhow=$(echo "$deps"/libanyhow-*.rlib)"
       --extern "tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib)"
       -L "native=$(echo "$d"/target/release/build/tikv-jemalloc-sys-*/out/lib)")
mkdir -p "$d/extra"
rustc +1.95.0 "${flags[@]}" "$p/probe.rs" --out-dir "$d/extra"
for f in "$d"/paths/{5,6}/driver "$d/extra/probe"; do
    nm -SC "$f" | grep -E 'paths::numeric_paths$|drop_in_place<.*process::Command>|format_err$|anyhow::error::.*::msg$' | cut -c1-180
done
du -sh "$d"
