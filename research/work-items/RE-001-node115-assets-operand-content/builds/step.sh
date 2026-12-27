#!/bin/bash
# step.sh NAME [COMMAND]: run one build of steps.tsv with the replacement tools in cross/, then pair its objects with #115
# (place.py). Run from the repository root. CARGO_TARGET_DIR is the scratch folder; $O is the output folder of the step.
export P=$(cd "$(dirname "$0")" && pwd) W=research/work-items T=${CARGO_TARGET_DIR:?scratch folder}
export CROSS_TOOLCHAIN=${CROSS_TOOLCHAIN:-$(dirname "$(rustup which --toolchain 1.95.0 rustc)")}
export STEP=$1; cmd=${2:-$(awk -F'\t' -v n="$1" '$1==n{print $2}' "$P/${STEPS:-steps.tsv}")}
export O=${T#$PWD/}/o/$STEP OBJOUT=$T/linked/$STEP CARGO_NET_OFFLINE=true; mkdir -p "$T/o" "$OBJOUT" "${LOGS:=$T/logs}"
f=$(df -m "$T" | awk 'NR==2{print $4}'); [ "$f" -gt $(( ${FOUR_NEED_MB:-700} - 60 )) ] || { echo "$STEP: only $f MB free"; exit 1; }
G=/opt/homebrew/opt/coreutils/libexec/gnubin; t=$SECONDS
# no network; no writes into the checkout except the scratch folder and the logs
export GUARD="(version 1)(allow default)(deny network*)(deny file-write* (subpath \"$(pwd -P)\"))(allow file-write* (subpath \"$T\")(subpath \"$LOGS\"))"
PATH=$P/cross:$G:$PATH BASH_ENV=$P/cross/env.sh sandbox-exec -p "$GUARD" bash -c "$cmd" > "$LOGS/$STEP" 2>&1
echo "## $STEP $((SECONDS-t))s, $(ls "$OBJOUT" | wc -l) linked objects, $f MB free"
python3 "$P/place.py" "$OBJOUT" "$O" | cut -c1-220 | head -14
rm -rf "$OBJOUT" "$OBJOUT.cargo.log" "$OBJOUT-default" "$T/o/$STEP" "$T/lt-tree/work"
