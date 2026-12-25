#!/usr/bin/env bash
# Run at the repository root. Target read only. Generated executables stay unexecuted.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
export PYTHONDONTWRITEBYTECODE=1
if command -v sha256sum >/dev/null; then
    sha256sum -c "$p/INPUTS.sha256" >/dev/null
else
    shasum -a 256 -c "$p/INPUTS.sha256" >/dev/null
fi
echo 'PASS external inputs'
python3 -B "$p/replay.py"
python3 -B "$p/provenance.py"
python3 -B "$p/challenge.py"
python3 -B "$p/policy.py"
case $# in
    0) ;;
    2) test "$1" = --rebuild; bash "$p/rebuild.sh" "$2" ;;
    *) echo 'usage: replay.sh [--rebuild twin35-output-directory]' >&2; exit 2 ;;
esac
