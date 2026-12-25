#!/usr/bin/env bash
# Save only the collection object's arguments to rustc's linker. No ELF is produced.
set -eu
for arg in "$@";do
  case "$arg" in
    *sets.sets.*.rcgu.o|*sets*.core-*.rcgu.o) cp "$arg" "$SELECTED/" ;;
  esac
done
