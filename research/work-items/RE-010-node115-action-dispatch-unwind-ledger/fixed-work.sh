#!/bin/bash
# fixed-work.sh OUT SCRIPT WORKDIR [ARGS...]: for collect.py. Runs a packet verifier (SCRIPT, path from the repository
# root) that compiles into a fixed directory WORKDIR instead of a tempfile.TemporaryDirectory, then copies every object
# file under WORKDIR into OUT so collect.py finds them. WORKDIR is emptied first, so only this run objects are copied.
set -euo pipefail
out=$(realpath -m "$1"); script="$2"; work="$3"; shift 3
mkdir -p "$out"
rm -rf "$work"
python3 -B "$script" "$@"
n=0
for f in $(find "$work" -name "*.o"); do
    n=$((n + 1))
    cp "$f" "$out/$n-$(basename "$f")"
done
echo "fixed-work.sh: copied $n objects from $work"
