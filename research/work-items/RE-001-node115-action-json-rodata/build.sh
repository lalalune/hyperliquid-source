#!/bin/bash
set -euo pipefail
root=${1:?fresh directory under work}
mkdir "$root"
bash research/work-items/RE-005-i3912-json-action-readers/build.sh "$root/json"
for tag in upper lower ref; do
    folder=$root/$tag/x86_64-unknown-linux-gnu/release/deps
    mkdir -p "$folder"
    for obj in "$root/json/$tag"/*.rcgu.o; do
        ln -s "$PWD/$obj" "$folder/${obj##*/}.rcgu.o"
    done
done
