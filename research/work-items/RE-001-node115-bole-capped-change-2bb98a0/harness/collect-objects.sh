#!/bin/bash
# Stands in for the linker: copies every object of the link step into $OBJECTS and links nothing.
mkdir -p "$OBJECTS"
out=
args=()
for a in "$@"; do case "$a" in @*) while IFS= read -r l; do l=${l%\"}; args+=("${l#\"}"); done < "${a#@}";; *) args+=("$a");; esac; done
prev=
for a in "${args[@]}"; do
  [ "$prev" = "-o" ] && out=$a
  case "$a" in *.rcgu.o) cp "$a" "$OBJECTS/";; esac
  prev=$a
done
[ -n "$out" ] && : > "$out"
exit 0
