#!/usr/bin/env bash
set -eu
# Limit pre-link inlining in the library. The test driver uses normal ThinLTO.
if [[ ${2:-} == --crate-name && ${3:-} == core_open && " $* " == *" --crate-type lib "* ]]; then
    exec "$@" -Cllvm-args=-inline-threshold=75
fi
exec "$@"
