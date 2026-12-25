#!/usr/bin/env bash
# Observe Get(skip_filters=true) in a separate build over the identical SSTs.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
native=$(realpath "$1")
out=$(realpath -m "$2")
mkdir "$out" "$out/src"
cp "$p/native.sh" "$p/sequences.cc" "$out/src/"
(cd "$p"; sha256sum reference.cc skip.patch skip.sh)
patch --batch --silent -o "$out/src/reference.cc" "$p/reference.cc" <"$p/skip.patch"
bash "$out/src/native.sh" "$native" "$out/generated"
for f in fixtures.txt entries.txt sequences.txt; do
  cmp "$out/generated/run1/$f" "$p/$f"
  echo "identical $f"
done
awk '$2=="first" || $2=="firstfull" {print "skip", $2, $3, $4, $8}' \
  "$out/generated/run1/lookups.txt" > "$out/skip.txt"
(cd "$out"; sha256sum skip.txt)
