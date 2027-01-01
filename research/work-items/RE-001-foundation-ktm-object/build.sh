#!/bin/bash
set -euo pipefail
if [ "$#" -ne 2 ]; then
    echo "usage: $0 <arg1> <arg2>" >&2
    exit 2
fi
out=$1
p=research/work-items
mkdir -p "$out/src"
cp "$p/RE-001-node115-oracle-trackers-27f7890/src/lib.rs" "$out/src/"
cp "$p/RE-001-foundation-precompile-outer/src/main.rs" "$out/src/"
cp "$p/RE-001-foundation-oracle-scalar/build.sh" "$out/"
for run in o5 b5 o10 b10;do
    taskset -c 0-4 bash "$out/build.sh" "$out/$run" "$2" "${run:1}"
done
