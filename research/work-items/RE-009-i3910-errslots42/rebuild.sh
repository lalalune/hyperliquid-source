#!/usr/bin/env bash
# Run from repository root on x86-64 Linux. Compile probes only.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
mkdir "${1:?new scratch directory}"
scratch=$(cd "$1" && pwd)
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true
sha256sum -c --quiet "$here/inputs.sha256"
p=research/work-items/RE-009-i3910-errors41
bash "$p/compile.sh" "$scratch/fresh"
cmp "$scratch/fresh/compiler.json" "$p/compiler.json"
PYTHONPATH=research/work-items/RE-009-i3910-rocksdb-error-vtables \
  python3 -B - "$scratch/trial" <<'PY'
import objects, sys
from pathlib import Path
objects.build(Path(sys.argv[1]))
PY
python3 -B "$here/capture42.py" "$scratch/trial/target/release/deps" "$scratch/fresh" "$scratch/rocks.json"
cmp "$here/rocks.json" "$scratch/rocks.json"
python3 -B "$here/verify42.py" --propose "$scratch/replacements.json"

bash "$here/fold.sh" "$scratch/fresh"
