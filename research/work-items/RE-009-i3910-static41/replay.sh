#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
if command -v sha256sum >/dev/null; then check=(sha256sum -c); else check=(shasum -a 256 -c); fi
(cd "$here" && "${check[@]}" MANIFEST.sha256 >/dev/null)
"${check[@]}" "$here/INPUTS.sha256" >/dev/null
case $# in
  0) ;;
  2) test "$1" = --rebuild
     bash "$here/rebuild.sh" "$2" ;;
  *) echo "usage: replay.sh [--rebuild new-output-directory]" >&2; exit 2 ;;
esac
python3 -B "$here/predict.py"
python3 -B "$here/verify.py"
