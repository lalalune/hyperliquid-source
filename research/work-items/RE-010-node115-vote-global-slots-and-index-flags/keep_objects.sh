#!/bin/bash
# Stands for the linker: copies the objects of the final link to $KEEP_OBJ and links nothing.
mkdir -p "$KEEP_OBJ"
for a in "$@"; do
  case "$a" in
    *.rcgu.o) cp "$a" "$KEEP_OBJ"/ ;;
    @*) grep -o '[^"]*rcgu.o' "${a#@}" | while read -r o; do cp "$o" "$KEEP_OBJ"/; done ;;
  esac
done
exit 0
