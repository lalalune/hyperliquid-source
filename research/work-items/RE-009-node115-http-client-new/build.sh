#!/usr/bin/env bash
# Build the probe with rustc 1.95.0. Usage: build.sh OUT_DIR (prints the deps directory match.py reads).
# The harness is copied to OUT_DIR/ws; hyper 0.14.16 and hyper-tls 0.5.0 are copied there from the cargo
# registry (fetched through RE-002-i3929-hyper-fork-tls-tracing-log-census) and hyper gets hyper-fork.patch,
# as in RE-002-i3929-p01-hyper-fork-client. HARNESS_SRC replaces harness/src (used by controls.py).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
ws="$out/ws"
rm -rf "$ws" && mkdir -p "$ws"
cp -r "$here/harness/Cargo.toml" "$here/harness/Cargo.lock" "$here/harness/hyper-fork.patch" "$ws/"
cp -r "${HARNESS_SRC:-$here/harness/src}" "$ws/src"
(cd "$here/../RE-002-i3929-hyper-fork-tls-tracing-log-census/harness" && cargo +1.95.0 fetch --locked >&2)
src=$(ls -d "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/hyper-0.14.16 | head -1)/..
cp -r "$src/hyper-0.14.16" "$ws/hyper-fork"
cp -r "$src/hyper-tls-0.5.0" "$ws/hyper-tls-fork"
chmod -R u+w "$ws/hyper-fork" "$ws/hyper-tls-fork"
for d in hyper-fork hyper-tls-fork; do
  rm -f "$ws/$d/Cargo.lock" "$ws/$d/.cargo-ok" "$ws/$d/Cargo.toml.orig" "$ws/$d/.cargo_vcs_info.json"
done
(cd "$ws/hyper-fork" && patch -p1 -s < ../hyper-fork.patch)
rm -f "$out"/release/deps/*.o
RUSTFLAGS="-C save-temps ${EXTRA_RUSTFLAGS:-}" CARGO_TARGET_DIR=$out cargo +1.95.0 build --locked --release --manifest-path "$ws/Cargo.toml" >&2
echo "$out/release/deps"
