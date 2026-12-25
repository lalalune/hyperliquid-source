#!/bin/bash
# Run from the checkout root with local Cargo inputs, rustc 1.95.0 and the authenticated node.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
export CARGO_NET_OFFLINE=true OPENBLAS_NUM_THREADS=1 RAYON_NUM_THREADS=1 PYTHONDONTWRITEBYTECODE=1
sha256sum --quiet -c "$p/INPUTS.sha256"
python3 -B -c 'import capstone,numpy,sys;print("Python",sys.version.split()[0],"Capstone",capstone.__version__,"NumPy",numpy.__version__)'
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
bash "$p/build.sh" "$d"
python3 -B "$p/replay.py" "$d"
python3 -B "$p/proposal.py" >/dev/null
