#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-012-node115-node-time-lock-directory
out=$(realpath -m "$1")
mkdir "$out"
cp -r "$p/probe" "$out/"
cp -r src/node115-base/vendor/anyhow-1.0.86 "$out/probe/anyhow"
cd "$out/probe"
cat >>base/src/fu.rs <<'RS'

#[inline(never)]
pub fn retain() {
    std::hint::black_box(anyhow::__private::format_err as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
    std::hint::black_box(anyhow::Error::msg::<String> as *const ());
    std::hint::black_box(anyhow::Error::msg::<&'static str> as *const ());
}
RS
printf '\n[profile.release.package.base]\ncodegen-units = 12\n' >>Cargo.toml
sed -i '/fn main() {/a\    base::fu::retain();\n    black_box(base::fu::is_dir as *const ());\n    black_box(base::fu::ensure_dirs as *const ());' hl/src/main.rs
RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$out/target" cargo +1.95.0 build --release --offline --locked -j4
