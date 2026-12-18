#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
old=research/work-items/RE-012-node115-whole-transport-proof
logs=$(mktemp -d work/owned-lock.XXXXXXXX)
# Keep the upstream build unchanged and recover its mktemp output path.
builds=()
for id in first second; do
    bash -x "$old/build.sh" >"$logs/$id.log" 2>"$logs/$id.trace"
    dir=$(sed -n 's/^+ b=\(work\/whole-build\.[[:alnum:]]*\)$/\1/p' "$logs/$id.trace")
    test -d "$dir"
    builds+=("$dir")
done
diff -u "$logs/first.log" "$logs/second.log"
python3 -B "$p/check.py" "${builds[@]}" "$@"
