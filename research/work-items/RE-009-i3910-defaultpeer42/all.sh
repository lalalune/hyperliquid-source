#!/usr/bin/env bash
set -euo pipefail
mkdir "$base/obj"
for file in "$@";do case "$file" in *.uses-*.o) cp "$file" "$base/obj/";; esac;done
exec cc "$@"
