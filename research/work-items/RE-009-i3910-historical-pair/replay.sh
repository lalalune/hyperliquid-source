#!/bin/bash
# Run from the checkout root with rustc 1.95.0 already installed. Static only.
set -euo pipefail
p=$(dirname "$0")
export CARGO_NET_OFFLINE=true PYTHONDONTWRITEBYTECODE=1 OPENBLAS_NUM_THREADS=1 RAYON_NUM_THREADS=1
sha256sum -c "$p/INPUTS.sha256" --quiet
rustc +1.95.0 -Vv
python3 -B -c 'import capstone,numpy,sys;print("Python",sys.version.split()[0],"Capstone",capstone.__version__,"NumPy",numpy.__version__)'
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
bash "$p/build.sh" "$d/one" 256
bash "$p/build.sh" "$d/two" 256
bash "$p/build.sh" "$d/alternate" 9
bash "$p/build.sh" "$d/inline" 256 inline
python3 -B "$p/replay.py" "$d/one/post" "$d/two/post" "$d/alternate/post" "$d/inline/post"
