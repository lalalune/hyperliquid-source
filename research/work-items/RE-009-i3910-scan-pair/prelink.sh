#!/usr/bin/env bash
# Only adjust the archive library. In particular the Cargo root keeps opt-level 2.
set -euo pipefail
if [[ "${2:-}" == --crate-name && "${3:-}" == node115_archive_block ]]; then
    printf '%s\n' "$PAIR_CASE" > "$PAIR_MARKER"
    case "$PAIR_CASE" in
        stock) ;;
        250|251) exec "$@" "-Cllvm-args=-inline-threshold=$PAIR_CASE" -Cremark=inline ;;
        lean) exec "$@" -Cllvm-args=-inline-threshold=251 ;;
        *) exit 2 ;;
    esac
fi
exec "$@"
