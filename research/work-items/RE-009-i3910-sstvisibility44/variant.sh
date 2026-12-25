#!/usr/bin/env bash
# Native ordering or split-limit controls.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
mkdir "$2"
python3 -B "$p/variants.py" "$4" >"$2/reference.cc"
cp "$p/native.sh" "$2/"
bash "$2/native.sh" "$1" "$2/matrix" "$3"
