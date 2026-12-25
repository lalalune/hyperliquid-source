#!/usr/bin/env bash
# Run after joint/run.sh. Reuse its dependency tree but recompile the two local crates.
set -euo pipefail
q=$(cd "$(dirname "$0")" && pwd)
w=${1:?work/name}
test -r "$w/typed/app"
bash "$q/compile.sh" "$w" typed 15
bash "$q/compile.sh" "$w" reverse 15
bash "$q/compile.sh" "$w" typed 8
python3 -B "$q/submit.py" "$w"
