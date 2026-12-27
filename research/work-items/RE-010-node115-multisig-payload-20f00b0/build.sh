#!/usr/bin/env bash
# Offline cross-target ThinLTO build of the MultiSigPayload buffered-content reader (0x20f00b0).
# Uses only rustc/cargo 1.95.0 and repository-vendored crates; skips final link; executes nothing built.
set -euo pipefail

out=${1:?fresh output directory}
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
target=x86_64-unknown-linux-gnu

if [ -e "$out" ]; then
  echo "output directory already exists: $out" >&2
  exit 1
fi
mkdir -p "$out/objects" "$out/cargo_home"
out=$(cd "$out" && pwd)

rustc +1.95.0 -vV
export CARGO_HOME="$out/cargo_home"
export CARGO_TARGET_DIR="$out/target"
export CARGO_INCREMENTAL=0
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=true
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src"

cargo +1.95.0 build \
  --release \
  --offline \
  --locked \
  --target "$target" \
  --manifest-path "$here/harness/Cargo.toml"

cp "$out/target/$target/release/deps"/requests-*.rcgu.o "$out/objects/"
rm -rf "$out/target" "$out/cargo_home"
