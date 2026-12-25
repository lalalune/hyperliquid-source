#!/usr/bin/env bash
# Native offline cross-checks. Run at a repository root containing blocks41.
set -euo pipefail
test "$(uname -sm)" = "Linux x86_64"
p=$(cd "$(dirname "$0")" && pwd)
native=$(realpath "$1")
out=$(realpath -m "$2")
codec=$(realpath "$3")
zlib=$(realpath "$4")
mkdir "$out"
export TMPDIR="$out"
bash "$p/build.sh" "$codec" "$out/z156" > "$out/build.log"
bash "$p/cases.sh" "$native" "$out" "$zlib" > "$out/native.log" 2>&1
cat "$out/build.log" "$out/native.log"
