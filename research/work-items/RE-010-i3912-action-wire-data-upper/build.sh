#!/bin/bash
# build.sh OUT NAME...: run the recipes of recipes.tsv from the repository root and capture the data objects of each build.
# OUT must be a new folder; captures go to OUT/caps. "all" runs every recipe. Nothing that is built here is executed.
set -u
P=$(cd "$(dirname "$0")" && pwd); cd "$P/../../.." || exit 2
T=${1:?usage: build.sh OUT NAME...}; shift; mkdir -p "$T/caps" || exit 2; T=$(cd "$T" && pwd)
[ "${1:-}" = all ] && set -- $(cut -f1 "$P/recipes.tsv")
export W=research/work-items D=$T/deps CAPS=$T/caps CARGO_NET_OFFLINE=true
for n in "$@"; do
  c=$(awk -F'\t' -v n="$n" '$1==n{print $2}' "$P/recipes.tsv"); [ -n "$c" ] || { echo "no recipe $n"; exit 2; }
  export O=work/awdu-$n OBJOUT=$T/linked-$n; mkdir -p "$OBJOUT"      # some recipes accept only a folder directly under work/
  bash -c "$c" > "$T/log.$n" 2>&1; echo "$n exit $?"
  python3 "$P/capture.py" "$n" "$OBJOUT" "$O"
  rm -r "$OBJOUT" "$PWD/work/awdu-$n"
done
