#!/bin/bash
# Stands in for the linker: keeps the final objects that rustc hands over, and links nothing.
for f in "$@"; do case $f in *.rcgu.o) mv "$f" "$OBJECTS/";; esac; done
