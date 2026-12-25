#!/bin/bash
# step.sh STEP...: run builds of steps.tsv on this Mac without a linker or network, then search their objects (records.py take).
# From the repository root; CARGO_TARGET_DIR is the scratch folder. The replacement tools and helper scripts are those of
# RE-005-node115-action-wire-rodata-low; the linker stand-in keeps the objects of each link in a folder of its own, and cargo drops
# -Cllvm-args=-threads, which this LLVM build does not know, from RUSTFLAGS as rustc's stand-in does.
export H=$(cd "$(dirname "$0")" && pwd) W=research/work-items T=${CARGO_TARGET_DIR:?scratch folder} CARGO_NET_OFFLINE=true
export P=$PWD/$W/RE-005-node115-action-wire-rodata-low
export CROSS_TOOLCHAIN=${CROSS_TOOLCHAIN:-$(dirname "$(rustup which --toolchain 1.95.0 rustc)")}
G=/opt/homebrew/opt/coreutils/libexec/gnubin; X=$T/cross; rm -rf "$X"; cp -R $P/cross "$X"
sed -i.bak 's|^k=$OBJOUT;|k=$OBJOUT/$$;|' "$X/fakeld" && grep -q '^k=$OBJOUT/$$;' "$X/fakeld" || { echo "fakeld changed"; exit 1; }
sed -i.bak "s/'s\/-C ?save-temps\/\/g'/'s\/-C ?(save-temps|llvm-args=-threads=[0-9]+)\/\/g'/" "$X/cargo" && grep -q 'threads=\[0-9\]+)' "$X/cargo" || { echo "cargo changed"; exit 1; }
for n in "$@"; do
  c=$(awk -F'\t' -v n="$n" '$1==n{print $2}' "$H/steps.tsv"); [ -n "$c" ] || { echo "no step $n"; exit 1; }
  export O=work/awu-$n OBJOUT=$T/linked/$n; mkdir -p "$OBJOUT"; t=$SECONDS
  ( unset CARGO_TARGET_DIR; PATH=$X:$G:$PATH BASH_ENV=$X/env.sh bash -c "$c" ) > "$T/$n.log" 2>&1
  echo "## $n $((SECONDS-t))s, $(find "$OBJOUT" -name '*.o' | wc -l) linked objects"
  python3 -B "$H/records.py" take "$n" "$OBJOUT" $([ -d "$O" ] && echo "$O") || tail -5 "$T/$n.log"
  rm -rf "$OBJOUT" "$OBJOUT.cargo.log" "$O" "$O"-*
done
