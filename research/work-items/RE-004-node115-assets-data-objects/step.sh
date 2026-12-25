#!/bin/bash
# step.sh NAME...: run builds of steps.tsv from the repository root with the stand-in tools of cross/ and capture their data objects.
# Scratch goes to work/assets-data (or $SCRATCH, a path relative to the root); captures to caps/ there. Nothing built here is run.
P=$(cd "$(dirname "$0")" && pwd); C=$P/../RE-008-node115-staking-data-objects/cross; cd "$P/../../.." || exit 2
S=${SCRATCH:-work/assets-data}; mkdir -p "$S/caps" "$S/log"; export P W=research/work-items CAPS=$PWD/$S/caps CARGO_NET_OFFLINE=true
export CROSS_TOOLCHAIN=${CROSS_TOOLCHAIN:-$(dirname "$(rustup which --toolchain 1.95.0 rustc)")}
G=/opt/homebrew/opt/coreutils/libexec/gnubin      # GNU tools on macOS
[ "${1:-}" = all ] && set -- $(cut -f1 "$P/steps.tsv")
for n in "$@"; do
  c=$(awk -F'\t' -v n="$n" '$1==n{print $2}' "$P/steps.tsv"); [ -n "$c" ] || { echo "no step $n"; exit 2; }
  export O=$S/$n OBJOUT=$PWD/$S/linked-$n TMPDIR=$PWD/$S/tmp CARGO_TARGET_DIR=$PWD/$S/$n/ct; mkdir -p "$OBJOUT" "$O" "$TMPDIR"; s=$SECONDS
  PATH=$P/cross:$C:$G:$PATH BASH_ENV=$C/env.sh bash -c "$c" > "$S/log/$n" 2>&1; echo "## $n exit $? $((SECONDS-s))s"
  [ "$n" = regval ] || python3 -B "$P/capture.py" "$n" "$OBJOUT" "$O" | cut -c1-600
  [ "$n" = sites ] && cp "$O/s/sites.o" "$CAPS/"
  rm -rf "$OBJOUT" "$OBJOUT.cargo.log" "$OBJOUT-default" "$O" "$TMPDIR"
done
