#!/usr/bin/env bash
# Rebuild the time-lock paths and retain real post-ThinLTO sections.
set -euo pipefail
out=$1
p=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$out"
d=$(cd "$out" && pwd)
root=research/work-items/RE-012-node115-node-time-lock-directory
mkdir "$d/extra" "$d/early" "$d/rotate" "$d/late"
cp -r "$root/probe" "$d/"
cp -r src/node115-base/vendor/anyhow-1.0.86 "$d/probe/anyhow"
cp "$p/probe.rs" src/node-runtime/vendor/rmp-0.8.15/src/marker.rs "$d"
cat "$root/projections/roots.rs" >> "$d/probe/base/src/fu.rs"
cd "$d/probe"
printf '\n[profile.release.package.base]\ncodegen-units = 16\n' >>Cargo.toml
sed -i '/fn main() {/a\    base::fu::retain();\n    black_box(base::fu::is_dir as *const ());\n    black_box(base::fu::ensure_dirs as *const ());' hl/src/main.rs
export TMPDIR="$d" CARGO_TARGET_DIR="$d/target" CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true
export CARGO_INCREMENTAL=0 RAYON_NUM_THREADS=1
rustc +1.95.0 -Vv
cargo +1.95.0 -V
triple=x86_64-unknown-linux-gnu
# Use the harness-rematch compile-only settings. No native code is linked.
cargo +1.95.0 \
    --config "target.$triple.jemalloc.rustc-link-lib=[]" \
    rustc -p hl --release --offline --locked --target "$triple" -j1 -- \
    -C linker=/usr/bin/true -C save-temps -C llvm-args=-import-instr-limit=250 -C llvm-args=-rotation-max-header-size=0
lld=$(rustc +1.95.0 --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld
"$lld" -flavor gnu --version
cd "$d/target/$triple/release/deps"
for obj in hl-*.base-*.rcgu.o;do
    bc="${obj%.o}.thin-lto-after-pm.bc"
    "$lld" -flavor gnu -r --lto-O3 --lto-newpm-passes=loop-rotate \
        -mllvm=-trap-unreachable -mllvm=-no-trap-after-noreturn \
        -mllvm=-x86-relax-relocations=false "$bc" \
        --lto-obj-path="$d/rotate/$obj" -o "$d/rotate/$obj.partial"
    "$lld" -flavor gnu -r --lto-O3 \
        '--lto-newpm-passes=function(loop(loop-rotate),instcombine,simplifycfg)' \
        -mllvm=-trap-unreachable -mllvm=-no-trap-after-noreturn \
        -mllvm=-x86-relax-relocations=false "$bc" \
        --lto-obj-path="$d/late/$obj" -o "$d/late/$obj.partial"
    mv "$obj" "$d/early/"
done
# Include unmodified companion objects of this same hl link, including
# the handle_error and panic_in_cleanup definitions in alloc and core.
mv hl-*.o "$d/late/"
du -sh "$d"
# The dependencies are retained for the next link. Remove only this scratch
# build's intermediate ThinLTO files.
rm -f hl-*.bc hl-*.o "$d/late/"*.partial "$d/rotate/"*.partial
rustc +1.95.0 --crate-name probe --edition=2024 -C linker=/usr/bin/true \
    -C opt-level=3 -C overflow-checks=yes -C codegen-units=16 -C lto=thin -C save-temps \
    --extern "tikv_jemallocator=$(echo "$PWD"/libtikv_jemallocator-*.rlib)" \
    -L "dependency=$PWD" --out-dir "$d/extra" "$d/probe.rs"
du -sh "$d"
rm -f "$d/extra/"*.bc
for group in early rotate late extra; do
    echo "$group"
    nm -SC "$d/$group/"*.o 2>/dev/null | grep -E '(0000000000000(340|064|080|5c6) .*::(from_iter|fmt|grow_one)|0000000000000080 .*drop_in_place)' | cut -c1-178 || true
done
