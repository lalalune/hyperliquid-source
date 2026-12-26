#!/bin/bash
# Stand-in for the linker: keeps the objects of the program in $OBJECTS. Nothing is linked, nothing is run.
mkdir -p "$OBJECTS"; l=()
for a in "$@"; do case "$a" in @*) while IFS= read -r x; do l+=("$x"); done < "${a#@}" ;; *) l+=("$a") ;; esac; done
p=""
for a in "${l[@]}"; do
  a=${a%\"}; a=${a#\"}
  if [ "$p" = -o ]; then : > "$a"; fi
  case "$a" in *.o) cp "$a" "$OBJECTS/" ;; esac
  p=$a
done
