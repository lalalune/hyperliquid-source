#!/usr/bin/env bash
set -euo pipefail
here=$(realpath "$(dirname "$0")")
p=research/work-items/RE-012-node115-node-time-lock-directory
out=$(realpath -m "$1")
mkdir "$out"
cp -r "$p/probe" "$out/"
cp -r src/node115-base/vendor/anyhow-1.0.86 "$out/probe/anyhow"
cd "$out/probe"
cat "$here/roots.rs" >>base/src/fu.rs
printf '\n[profile.release.package.base]\ncodegen-units = 16\n' >>Cargo.toml
sed -i '/fn main() {/a\    base::fu::retain();\n    black_box(base::fu::is_dir as *const ());\n    black_box(base::fu::ensure_dirs as *const ());' hl/src/main.rs
CARGO_TARGET_DIR="$out/target" cargo +1.95.0 rustc -p hl --release --offline --locked -j4 -- \
    -C save-temps -C llvm-args=-import-instr-limit=250 -C llvm-args=-rotation-max-header-size=0
lld=$(rustc +1.95.0 --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld
"$lld" -flavor gnu --version
mkdir -p "$out/all"
cd "$out/target/release/deps"
for obj in hl-*.base-*.rcgu.o; do
 bc="${obj%.o}.thin-lto-after-pm.bc"
 "$lld" -flavor gnu -r --lto-O3 --lto-newpm-passes=loop-rotate \
            -mllvm=-trap-unreachable -mllvm=-no-trap-after-noreturn \
            -mllvm=-x86-relax-relocations=false "$bc" \
            --lto-obj-path="$out/all/$obj" -o "$out/all/$obj.partial"
done
