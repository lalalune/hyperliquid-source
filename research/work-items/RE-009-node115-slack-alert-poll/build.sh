#!/usr/bin/env bash
# Usage: build.sh [VARIANT_DIR]   (env CGU = codegen units, default 4; OPT = opt-level of the probe package)
# Builds the probe with rustc 1.95.0 and compares every rebuilt copy of slack_alert::post's poll with
# node 115 0x15a0890..0x15a12d4. The hyper 0.14.16 fork and hyper-tls 0.5.0 are set up exactly as in
# RE-009-node115-http-client-new (same Cargo.lock, same hyper-fork.patch). VARIANT_DIR files replace
# the same-named files of harness/src. Output goes under TMPDIR.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
client="$here/../RE-009-node115-http-client-new"
out="${TMPDIR:-/tmp}/re009-slack-alert-poll"
ws="$out/ws"
rm -rf "$ws" && mkdir -p "$ws"
cp "$here/harness/Cargo.toml" "$here/harness/Cargo.lock" "$ws/"
cp "$client/harness/hyper-fork.patch" "$ws/"
cp -r "$here/harness/src" "$ws/src"
if [ $# -ge 1 ]; then cp "$1"/*.rs "$ws/src/"; fi
if [ -n "${OPT:-}" ]; then printf '\n[profile.release.package.hl_hf_probe]\nopt-level = %s\n' "$OPT" >> "$ws/Cargo.toml"; fi
(cd "$here/../RE-002-i3929-hyper-fork-tls-tracing-log-census/harness" && cargo +1.95.0 fetch --locked >&2)
src=$(ls -d "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/hyper-0.14.16 | head -1)/..
cp -r "$src/hyper-0.14.16" "$ws/hyper-fork"
cp -r "$src/hyper-tls-0.5.0" "$ws/hyper-tls-fork"
chmod -R u+w "$ws/hyper-fork" "$ws/hyper-tls-fork"
for d in hyper-fork hyper-tls-fork; do
  rm -f "$ws/$d/Cargo.lock" "$ws/$d/.cargo-ok" "$ws/$d/Cargo.toml.orig" "$ws/$d/.cargo_vcs_info.json"
done
(cd "$ws/hyper-fork" && patch -p1 -s < ../hyper-fork.patch)
CARGO_PROFILE_RELEASE_CODEGEN_UNITS="${CGU:-4}" CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/target" \
  cargo +1.95.0 build --locked --release -q --manifest-path "$ws/Cargo.toml" 2>/dev/null
python3 "$here/compare.py" "$out/target/release/hl_hf_probe" "$root/artifacts/node/115/hl-node"
