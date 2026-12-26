#!/bin/bash
# used as the linker: the objects after ThinLTO are the result, the program is never linked or run
list=()
for a in "$@"; do
  case "$a" in @*) while IFS= read -r line; do list+=("${line//\"/}"); done < "${a#@}";; *) list+=("$a");; esac
done
prev=
for a in "${list[@]}"; do
  [ "$prev" = -o ] && : > "$a"
  case "$a" in *.rcgu.o) cp "$a" "$OBJECTS/";; esac
  prev=$a
done
exit 0
