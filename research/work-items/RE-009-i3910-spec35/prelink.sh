#!/usr/bin/env bash
# Only the real archive library gets the explicit ThinLTO preparation.
set -euo pipefail
if [[ ${2:-} == --crate-name && ${3:-} == node115_archive_block ]]; then
    flags=(-Cllvm-args=-inline-threshold=251)
    case "$PROFILE_KEY" in
        stock) ;;
        explicit) flags+=(-Cno-prepopulate-passes '-Cpasses=thinlto-pre-link<O3>') ;;
        dce|adce) flags+=(-Cno-prepopulate-passes "-Cpasses=function($PROFILE_KEY),thinlto-pre-link<O3>") ;;
        *) exit 2 ;;
    esac
    flags+=(-Csave-temps)
    printf '%q ' "$@" "${flags[@]}" > "$PROFILE_DIR/archive.cmd"
    exec "$@" "${flags[@]}"
fi
if [[ ${2:-} == --crate-name && ${3:-} == archive_scan ]]; then
    printf '%q ' "$@" > "$PROFILE_DIR/application.cmd"
fi
exec "$@"
