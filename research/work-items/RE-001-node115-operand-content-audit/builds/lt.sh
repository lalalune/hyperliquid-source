#!/bin/bash
# lt.sh PACKET[:SCRIPT] [ARGS...]: run a packet's build script in a tree of links to this repository whose work/ folder is scratch, so
# that scripts with fixed output folders do not write into the shared checkout. The packet itself is copied (scripts that resolve their
# own path must land in the tree). One repetition instead of two ("a b", "first second"). All steps of a batch share the tree; step.sh empties its work/ folder.
p=${1%%:*}; s=build.sh; [ "$1" = "$p" ] || s=${1#*:}; shift
A=$T/lt-tree; R0=$(pwd -P)
if [ ! -d "$A" ]; then
  mkdir -p "$A/$W"
  for x in "$R0"/* "$R0"/.cargo; do n=${x##*/}; case $n in research|work) ;; *) [ -e "$x" ] && ln -s "$x" "$A/$n";; esac; done
  for x in "$R0"/research/*; do n=${x##*/}; [ $n = work-items ] || ln -s "$x" "$A/research/$n"; done
fi
mkdir -p "$A/work/action-wire-115"
/usr/bin/env python3 -B "$P/links.py" "$R0" "$A" "$p"
[ -L "$A/$W/$p" ] && rm "$A/$W/$p"
[ -d "$A/$W/$p" ] || { cp -R "$R0/$W/$p" "$A/$W/$p"; chmod -R u+w "$A/$W/$p"; }
cd "$A" || exit 1
export LT=1 R0 PYTHONPATH=$P/py
[ -n "${TWICE:-}" ] || [ "${s%.sh}" = "$s" ] || /usr/bin/sed -i '' -E 's/^( *for [a-z]+ in )(a|first|1|work\/drain-a) (b|second|2|work\/drain-b)(;| *$)/\1\2\4/' "$W/$p/$s"
case $s in *.py@*) python3 -B "$P/pycall.py" "$W/$p/${s%@*}" "${s#*@}" "$@";; *.sh) bash "$W/$p/$s" "$@";; *) python3 -B "$W/$p/$s" "$@";; esac
n=0; find "$A/work" \( -name '*.o' -o -name '*.a' \) -size +0 ! -path '*/deps/*' ! -path '*/build/*' | while read -r f; do n=$((n+1)); cp "$f" "$OBJOUT/lt$$-$n-${f##*/}"; done
