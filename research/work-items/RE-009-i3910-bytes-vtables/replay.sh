#!/usr/bin/env bash
# Run at repository root. Only an optional Rust synthetic unit test runs.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
if command -v sha256sum >/dev/null; then check=(sha256sum -c); else check=(shasum -a 256 -c); fi
(cd "$here" && "${check[@]}" MANIFEST.sha256 >/dev/null)
"${check[@]}" "$here/INPUTS.sha256" >/dev/null
python3 -B "$here/verify.py"
case $# in
  0) ;;
  2)
    test "$1" = --rebuild
    mkdir "$2"
    for opt in 2 3 s; do
      bash "$here/compile.sh" "$opt" "$2/o$opt"
    done
    python3 -B "$here/compiler.py" "$2"
    ;;
  *) echo "usage: replay.sh [--rebuild new-output-directory]" >&2; exit 2 ;;
esac
