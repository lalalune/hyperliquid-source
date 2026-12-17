#!/usr/bin/env bash
# Rebuild the model with each spelling of the validator loop (variant.py) and print the comparison summary.
# Usage: bash experiments.sh OUT
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
for v in freeze any_copied any_deref any_ref for_deref for_copied; do
  rm -rf "$out/model"; cp -r "$here/model" "$out/model"
  python3 "$here/variant.py" "$out/model/node/src/node.rs" "$v"
  (cd "$out/model" && CARGO_TARGET_DIR="$out/target" cargo +1.95.0 build --release --offline --locked -q 2>/dev/null)
  echo "variant: $v"
  python3 -B "$here/verify.py" --model "$out/target/release/hl" --trial
done
