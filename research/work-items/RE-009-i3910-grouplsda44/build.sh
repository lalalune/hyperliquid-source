#!/usr/bin/env bash
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
d=$1
mkdir "$d"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1
rustc +1.95.0 -vV
for x in a b; do
    python3 -B "$p/build.py" "$d/$x"
done
cmp "$d/a/profiles.json" "$d/b/profiles.json"
if [[ -f "$p/profiles.json" ]]; then cmp "$p/profiles.json" "$d/a/profiles.json"; fi
(cd "$d"; sha256sum a/profiles.json b/profiles.json)
