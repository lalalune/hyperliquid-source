#!/usr/bin/env bash
set -euo pipefail
d=$(dirname "$0")
out=${1:?fresh control directory}
[[ $out =~ ^work/[a-zA-Z0-9_-]+$ && ! -e $out ]]
mkdir "$out"
cp "$d/settlement.rs" "$out/"
sed "s/-e '717s/-e '645s\/inline\/inline(always)\/' -e '691s\/inline\/inline(always)\/' -e '717s/" \
    "$d/build.sh" >"$out/build.sh"
bash "$out/build.sh" "${out}build"
