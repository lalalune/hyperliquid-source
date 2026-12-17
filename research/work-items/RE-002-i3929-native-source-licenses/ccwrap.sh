#!/bin/bash
# Compiler wrapper: run the real compiler, then record every file the same command reads (make-style -M output).
real=/usr/bin/$(basename "$0" | sed 's/^wrap-//')
"$real" "$@"; rc=$?
compile=0; for a in "$@"; do case "$a" in -c) compile=1;; -E|-M|-MM|-S) exit $rc;; esac; done
if [ "$rc" = 0 ] && [ "$compile" = 1 ] && [ -n "$NATIVE_DEPS" ]; then
  args=(); skip=0
  for a in "$@"; do
    if [ "$skip" = 1 ]; then skip=0; continue; fi
    case "$a" in -o|-MF|-MT|-MQ) skip=1;; -c|-MD|-MMD|-MP) ;; *) args+=("$a");; esac
  done
  f=$(mktemp "$NATIVE_DEPS/XXXXXXXX.d")
  { echo "cwd $PWD"; "$real" "${args[@]}" -M 2>/dev/null; } > "$f"
fi
exit $rc
