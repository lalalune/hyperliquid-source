#!/bin/bash
# In place of a linker: copy the object files that rustc hands over (after ThinLTO) to $KEEP_OBJECTS and link nothing.
[ -n "$KEEP_OBJECTS" ] || exit 0
mkdir -p "$KEEP_OBJECTS"
for a in "$@"; do
  case $a in
    @*) tr -d '"' < "${a#@}" | tr ' ' '\n' | grep '\.o$' | while read -r f; do cp "$f" "$KEEP_OBJECTS/"; done;;
    *.o) cp "$a" "$KEEP_OBJECTS/";;
  esac
done
exit 0
