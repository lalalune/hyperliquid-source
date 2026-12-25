#!/usr/bin/env bash
# From the repository root. Use a fresh directory under work for detached outputs.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
mkdir "${1:?new scratch directory}"
dest=$(cd "$1" && pwd)
(cd "$here" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$here/inputs.sha256"
# This step reads only detached compiler records and a redacted node view.
python3 -B "$here/solve40.py" "$dest/forecast"
cmp "$dest/forecast/placed.bin" "$here/placed.bin"
cmp "$dest/forecast/prediction.json" "$here/prediction.json"
python3 -B "$here/project40.py" | cmp "$here/peers.json" -
python3 -B "$here/verify40.py"
python3 -B "$here/export40.py" "$dest/export"
