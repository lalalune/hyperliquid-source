#!/bin/bash
# The "linker" of harness.py: copies the objects that rustc would link to $KEEP, links nothing and writes an empty output file.
last="" all=()
for a in "$@"; do case "$a" in @*) while IFS= read -r x; do x=${x%\"}; all+=("${x#\"}"); done < "${a#@}";; *) all+=("$a");; esac; done
for a in "${all[@]}"; do
  [ "$last" = -o ] && : > "$a"
  case "$a" in *.rcgu.o) cp "$a" "$KEEP/";; esac
  last=$a
done
