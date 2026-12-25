#!/usr/bin/env bash
set -eu
for arg in "$@"; do
    if [[ "$arg" == *.rcgu.o && -f "$arg" || "$arg" == *.rcgu.o.rcgu.o && -f "$arg" ]]; then
        cp "$arg" objects/
    fi
done
exec cc "$@"
