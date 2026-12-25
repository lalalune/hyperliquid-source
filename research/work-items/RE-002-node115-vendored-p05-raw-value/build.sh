#!/bin/bash
# Offline ThinLTO build of the RPC router JSON probe harness, by that packet's own build.sh (unchanged).
set -euo pipefail
p=$(realpath "$(dirname "$0")"); root=$(realpath "$p/../../..")
out=$(realpath -m "${1:-$root/work/vendored-p05-raw-value}")
[ ! -e "$out" ] || { echo "$out exists" >&2; exit 1; }
rustc +1.95.0 -Vv
sh "$root/research/work-items/RE-011-i3922-evm-rpc-json-from-str/build.sh" "$out"
