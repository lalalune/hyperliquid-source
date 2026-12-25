#!/usr/bin/env bash
set -eu
rustc +1.95.0 -vV
python3 -B "$(dirname "$0")/verify.py" "$@"
