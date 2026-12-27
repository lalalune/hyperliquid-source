#!/bin/bash
# data-step.sh NAME...: run builds of ../../RE-004-node115-assets-data-objects/steps.tsv from the repository root with the stand-in tools there, then
# pair their objects with #115 (cap.py). Scratch goes to $SCRATCH, a path relative to the root. Nothing built here is run.
P=$(cd "$(dirname "$0")/../../RE-004-node115-assets-data-objects" && pwd); K=$(cd "$(dirname "$0")" && pwd); C=$P/../RE-008-node115-staking-data-objects/cross; cd "$P/../../.." || exit 2
S=${SCRATCH:-work/assets-data}; mkdir -p "$S/caps" "$S/log"; export P W=research/work-items CARGO_NET_OFFLINE=true
export CROSS_TOOLCHAIN=${CROSS_TOOLCHAIN:-$(dirname "$(rustup which --toolchain 1.95.0 rustc)")}
G=/opt/homebrew/opt/coreutils/libexec/gnubin      # GNU tools on macOS
[ "${1:-}" = all ] && set -- $(cut -f1 "$P/steps.tsv")
for n in "$@"; do
  c=$(awk -F'\t' -v n="$n" '$1==n{print $2}' "$P/steps.tsv"); [ -n "$c" ] || { echo "no step $n"; exit 2; }
  export O=$S/$n OBJOUT=$PWD/$S/linked-$n TMPDIR=$PWD/$S/tmp CARGO_TARGET_DIR=$PWD/$S/$n/ct; mkdir -p "$OBJOUT" "$O" "$TMPDIR"; s=$SECONDS
  PATH=$P/cross:$C:$G:$PATH BASH_ENV=$C/env.sh bash -c "$c" > "$S/log/$n" 2>&1; echo "## $n exit $? $((SECONDS-s))s"
  [ "$n" = regval ] || python3 -B "$K/cap.py" "a-$n" "$OBJOUT" "$O" | cut -c1-600
  rm -rf "$OBJOUT" "$OBJOUT.cargo.log" "$OBJOUT-default" "$O" "$TMPDIR"
done
