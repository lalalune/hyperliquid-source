#!/usr/bin/env bash
# Cargo supplies the real dependency graph. The wrapper runs only rustc and
# LLVM/archive tools. No target ELF, input data or generated application runs.
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
root=$(cd "${2:-"$packet/../../.."}" && pwd)
mkdir "${1:?new scratch directory}"
out=$(cd "$1" && pwd)
harness=$root/research/work-items/RE-001-node115-alt-hhq-vec-visitors-58ca280/harness
(cd "$root" && sha256sum --quiet -c "$packet/inputs.sha256")
cp -R "$harness" "$out/harness"
src=$out/harness/l/src/lib.rs
sed -i '/^pub fn exercise_all(b: /a\    walk::<Address, Signature>(std::hint::black_box(Default::default()));\n    walk::<CValidator, Signature>(std::hint::black_box(Default::default()));' "$src"
echo "f1a5159ee7d683877e1881ba725e350cfa435491149406a80a8a6d819c964ad1  $src" | sha256sum --quiet -c -
export CARGO_TARGET_DIR="$out" CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2
export RUSTFLAGS="-C symbol-mangling-version=v0"
cp "$packet/wrapper.py" "$out/wrapper.py"
chmod +x "$out/wrapper.py"
export RUSTC_WRAPPER="$out/wrapper.py"
rustc +1.95.0 -Vv
cargo +1.95.0 rustc --offline --locked --release --target x86_64-unknown-linux-gnu \
    --manifest-path "$out/harness/Cargo.toml" -p alt_state_decode_bin -- \
    -Csave-temps -Cdebuginfo=line-tables-only -Clinker=true
