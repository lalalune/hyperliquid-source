#!/usr/bin/env bash
# Rebuild the model with profile variants and print the comparison summary for each (negative controls).
# Usage: bash experiments.sh OUT
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
run() {
  echo "variant: $*"
  (cd "$here/model" && env "$@" CARGO_TARGET_DIR="$out/target" cargo +1.95.0 build --release --offline --locked -q 2>/dev/null)
  python3 -B "$here/verify.py" --model "$out/target/release/hl" --trial
}
for cgu in 2 3 4 5 6 8 16; do run CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$cgu; done
run CARGO_PROFILE_RELEASE_LTO=false
run CARGO_PROFILE_RELEASE_LTO=fat
run CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=false
run RUSTC_BOOTSTRAP=1 RUSTFLAGS=-Ztls-model=initial-exec
