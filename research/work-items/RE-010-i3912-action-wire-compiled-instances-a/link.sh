#!/bin/bash
# Stand-in for the linker: keeps the objects of each program in $OBJECTS/PROGRAM. Nothing is linked, nothing is run.
l=(); for a in "$@"; do case "$a" in @*) while IFS= read -r x; do l+=("$x"); done < "${a#@}" ;; *) l+=("$a") ;; esac; done
p=""; out=""
for a in "${l[@]}"; do a=${a%\"}; a=${a#\"}; [ "$p" = -o ] && out=$a; p=$a; done
[ -z "$out" ] || : > "$out"
b=$(basename "$out"); d=$OBJECTS/${b%-*}; mkdir -p "$d"
for a in "${l[@]}"; do a=${a%\"}; a=${a#\"}; case "$a" in *.rcgu.o) cp "$a" "$d/" ;; esac; done
exit 0
