#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Pass the authenticated repository root and a new scratch directory.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(realpath "$1")
work=$(realpath "$2")
mkdir "$work/evidence"
export PYTHONDONTWRITEBYTECODE=1 CARGO_NET_OFFLINE=true
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -c 'import sys, elftools, capstone; print(sys.version, elftools.__version__, capstone.__version__)'
bash "$here/build.sh" "$root" "$work" >"$work/build.log" 2>&1 || { tail -50 "$work/build.log"; exit 1; }
python3 "$here/compare.py" "$root" "$work"
python3 "$here/vectors.py" "$root" "$work/evidence"
"$work/runner" <"$work/evidence/vectors.tsv"
if "$work/no-guard" <"$work/evidence/vectors.tsv" 2>"$work/no-guard.log"; then
    echo 'Missing account guard escaped detection' >&2
    exit 1
fi
echo 'Rejected bypass of the account guard'
grep -A2 'assertion .* failed: reads ' "$work/no-guard.log"
