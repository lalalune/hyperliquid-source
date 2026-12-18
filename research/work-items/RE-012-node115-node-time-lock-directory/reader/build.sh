#!/usr/bin/env bash
set -euo pipefail
here=$(realpath "$(dirname "$0")")
p=research/work-items/RE-012-node115-node-time-lock-directory
out=$(realpath -m "$1")
mkdir "$out"
cp -r "$p/probe" "$out/"
cp -r src/node115-base/vendor/anyhow-1.0.86 "$out/probe/anyhow"
cd "$out/probe"
cat "$here/../listing/roots.rs" >>base/src/fu.rs
printf '\n[profile.release.package.base]\ncodegen-units = 12\n' >>Cargo.toml
sed -i '/fn main() {/a\    base::fu::retain();\n    black_box(base::fu::is_dir as *const ());\n    black_box(base::fu::ensure_dirs as *const ());' hl/src/main.rs
RUSTFLAGS="-C save-temps -C llvm-args=-import-instr-limit=250" CARGO_TARGET_DIR="$out/target" cargo +1.95.0 build --release --offline --locked -j4
