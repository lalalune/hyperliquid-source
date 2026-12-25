#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/../../.."
case "${1-}" in
    ""|--write) ;;
    *) echo "usage: $0 [--write]" >&2; exit 2 ;;
esac
export PYTHONDONTWRITEBYTECODE=1
export CARGO_BUILD_JOBS=1
mkdir -p work
out=$(mktemp -d "$PWD/work/oracle-115.XXXXXXXX")
trap 'rm -rf -- "$out"' EXIT
python3 -u "$here/vectors.py" "$@"
python3 -u "$here/producer_vectors.py" "$@"
python3 -u "$here/controls.py"
python3 -u "$here/build.py" "$out"
python3 -u "$here/check_oracle.py" "$out" "$@"
