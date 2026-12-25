#!/usr/bin/env bash
# Copy post-LTO object linker arguments only. Do not link an executable.
set -eu
for arg in "$@";do
  case "$arg" in
    *thin_readers*.rcgu.o) cp "$arg" "$SELECTED/" ;;
  esac
done
