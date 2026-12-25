#!/bin/bash
set -euo pipefail
root=${1:?fresh directory under work}
mkdir "$root"
bash research/work-items/RE-005-i3912-rmp-action-input/build.sh "$root/action" "$root/actions-deps"
# Present both main and imported CGUs to the existing switch scanner.
for tag in outlined input; do
    source=$root/action
    if [[ $tag == input ]]; then source=$source/input; fi
    folder=$root/$tag/x86_64-unknown-linux-gnu/release/deps
    mkdir -p "$folder"
    for obj in "$source"/*.rcgu.o; do
        ln -s "$PWD/$obj" "$folder/${obj##*/}.rcgu.o"
    done
done
