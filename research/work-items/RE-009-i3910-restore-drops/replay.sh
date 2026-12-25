#!/usr/bin/env bash
set -eu -o pipefail
packet=$(cd "$(dirname "$0")" && pwd)
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -B "$packet/sources.py"
python3 -B "$packet/verify.py"
python3 -B "$packet/negative.py"
if test "$#" -gt 0; then
    bash "$packet/build.sh" "$1"
    python3 -B "$packet/rebuild_check.py" "$1/objects.json"
fi
