#!/usr/bin/env bash
# From a checkout with #115, the previous probe and wave4. No network or runtime.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
(cd "$here" && sha256sum -c MANIFEST.sha256)
python3 -B "$here/verify.py"
python3 -B "$here/negative.py"
