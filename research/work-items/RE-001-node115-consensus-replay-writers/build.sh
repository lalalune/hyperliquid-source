#!/bin/bash
set -euo pipefail
here=$(realpath "$(dirname "$0")")
liner="$here/../RE-001-node115-liner-inputs"
out=$(realpath "${1:?fresh directory under work}")
(cd "$liner" && sha256sum -c MANIFEST.sha256) >&2
# Reuse the exact scratch setup and Cargo command. Keep the short-lived Line.
sed '/^compile$/,$d' "$liner/build.sh" > "$out/build.sh"
cp "$liner/inputs.rs" "$here/replay.rs" "$out/"
cat >> "$out/build.sh" <<'BUILD'
cp "$packet/replay.rs" base/src/
echo 'pub mod replay;' >>base/src/lib.rs
sed -i '/^fn main() {/a\    base::replay::keep();' hl/src/main.rs
compile
mkdir "$out/body"
cp "$out"/target/release/deps/hl-*.base-*.o "$out/body/"
sed -i '/^pub fn keep()/i // Root may inline in the control.' base/src/replay.rs
sed -i '/^#\[inline(never)\]$/{N;/Root may inline/d;P;D;}' base/src/replay.rs
compile
BUILD
bash "$out/build.sh" "$out"
