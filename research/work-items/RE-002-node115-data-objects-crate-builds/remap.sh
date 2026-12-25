#!/bin/bash
# RUSTC_WRAPPER: give each vendored crate the directory name that node #115 records for it. Lines and columns stay the compiler's.
# REMAP_TABLE has "name-version<TAB>directory"; the directories come from the node's own list of crate directories.
# The bitcode files that -Csave-temps leaves beside the objects are not compared and are deleted.
n=$(awk -F '\t' -v k="$CARGO_PKG_NAME-$CARGO_PKG_VERSION" '$1 == k { print $2; exit }' "$REMAP_TABLE")
d=$CARGO_MANIFEST_DIR
[ -z "$n" ] || set -- "$@" "--remap-path-prefix=$d=$n" "--remap-path-prefix=${d#"$PWD"/}=$n"
"$@" || exit $?
out='' name='' extra='' prev=''
for a in "$@"; do
    case $prev in --out-dir) out=$a ;; --crate-name) name=$a ;; esac
    case $a in extra-filename=*) extra=${a#*=} ;; esac
    prev=$a
done
[ -z "$out" ] || [ -z "$name" ] || rm -f "$out/$name$extra".*.bc
