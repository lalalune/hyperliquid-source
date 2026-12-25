#!/usr/bin/env bash
# Linux x86-64, one prebuilt debug archive set and one clean output directory.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
tree=$(realpath "$1")
archives=$(realpath "$2")
out=$(realpath -m "$3")
mkdir "$out" "$out/ties"
export LC_ALL=C TMPDIR="$out"
bash "$p/compiler.sh" "$tree" "$out/compiler" >"$out/compiler.log"
cp "$out/compiler/objects.json" "$out/"
bash "$p/native.sh" "$archives" "$out/main" "$tree" >"$out/native.log"
bash "$p/variant.sh" "$archives" "$out/order" "$tree" ties >"$out/ties.log"
bash "$p/variant.sh" "$archives" "$out/split" "$tree" limits >"$out/limits.log"
mkdir "$out/limits"
for f in fixtures.txt rows.txt; do
  grep -E '^[^ ]+ split5 ' "$out/main/run1/$f" |cmp - "$out/split/matrix/run1/$f"
done
for f in lookups.txt observations.log; do
  cp "$out/split/matrix/run1/$f" "$out/limits/"
done
for f in fixtures.txt rows.txt lookups.txt observations.log; do
  cp "$out/main/run1/$f" "$out/"
  cp "$out/order/matrix/run1/$f" "$out/ties/"
done
(cd "$out" && sha256sum compiler.log native.log ties.log limits.log limits/{lookups.txt,observations.log} objects.json fixtures.txt rows.txt \
  lookups.txt observations.log ties/{fixtures.txt,rows.txt,lookups.txt,observations.log})
