#!/usr/bin/env bash
# Run at the source root. No captured program or Rust probe runs.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
export PYTHONDONTWRITEBYTECODE=1 OPENBLAS_NUM_THREADS=1
if command -v sha256sum >/dev/null 2>&1; then
    check=(sha256sum -c)
else
    check=(shasum -a 256 -c)
fi
"${check[@]}" "$p/INPUTS.sha256" >/dev/null
(cd "$p"; "${check[@]}" BUILD.sha256 prediction.log)
case "$#" in
    0) ;;
    1)
        test "$1" = --rebuild
        d=$(mktemp -d)
        trap 'rm -rf "$d"' EXIT
        bash "$p/rebuild.sh" "$d"
        ;;
    *) echo 'usage: replay.sh [--rebuild]' >&2; exit 2 ;;
esac
python3 -B "$p/cohorts.py"
python3 -B "$p/replay.py"
python3 -B "$p/policy.py"
python3 -B research/work-items/RE-002-node115-thinlto-std-vendor-census-units/verify.py --controls
