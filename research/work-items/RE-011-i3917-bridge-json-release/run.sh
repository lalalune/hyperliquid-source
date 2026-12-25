#!/bin/bash
# run.sh OUT [STEP...]: build the named steps of steps.tsv, then the others that have no result in OUT yet (not with ONLY=1), for BUDGET seconds, with serde_json 1.0.152 and keep the functions that equal #115 (match.py).
# Works on macOS and Linux without a Linux linker or C compiler: cross/ keeps the objects that would be linked. Nothing built is run.
P=$(cd "$(dirname "$0")" && pwd); R=$(cd "$P" && while [ ! -e research/byte-windows.json ]; do cd ..; done; pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd); shift; T=${CARGO_TARGET_DIR:?folder for the build}; WINDOWS=${WINDOWS:-$P/windows.txt}
export CROSS_TOOLCHAIN=${CROSS_TOOLCHAIN:-$(dirname "$(rustup which --toolchain 1.95.0 rustc)")} CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0
Z=/home/ubuntu/hl/code_Mainnet/z_vendor; W=research/work-items STD=/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860
LISTS=$(ls "$P"/steps*.tsv)
[ -n "${ONLY:-}" ] || set -- "$@" $(awk -F'\t' 'FNR>1{print $1}' $LISTS)
for s in "$@"; do
  [ ! -e "$out/$s.json.gz" ] && [ ! -e "$out/$s.failed" ] || continue; [ $SECONDS -lt ${BUDGET:-280} ] || { echo "stopped before $s"; break; }
  IFS=$'\t' read -r _ manifest units flags args < <(awk -F'\t' -v n="$s" '$1==n' $LISTS); [ -n "$manifest" ] || { echo "no step $s"; exit 1; }
  t=$SECONDS; tree=$T/tree; rm -rf "$tree" "$T/b" "$T/linked"; mkdir -p "$T/linked" "$T/b"; export OBJOUT=$T/linked CARGO_TARGET_DIR=$T/b
  [ "$flags" != - ] || flags=
  case $manifest in
  keep:*)   # the build of a packet's own verify.py, unchanged; its verdict is not used
    ( unset CARGO_TARGET_DIR; cd "$R" && PATH=$P/cross:$PATH python3 -B $W/RE-011-i3917-bridge-unwind-objects/keep.py "$T/b/keep" "$T/linked" $W/${manifest#keep:}/verify.py $args ) > "$out/$s.log" 2>&1;;
  run:*)    # another build script of a packet
    ( cd "$R" && eval "PATH=$P/cross:\$PATH $args" ) > "$out/$s.log" 2>&1;;
  *)
  last=; case $manifest in *:*) last=${manifest#*:}; manifest=${manifest%%:*};; esac   # MANIFEST:FILE adds a last function to FILE
  m=$(python3 -B "$P/stage.py" "$R/$manifest" "$tree" $last) || exit 1
  # serde_json's own files get the path that #115 shows, so that its panic Locations can be compared whole
  export RUSTFLAGS="--remap-path-prefix=$tree/src/global-constants/vendor/serde_json-1.0.152=$Z/serde_json --remap-path-prefix=$CROSS_TOOLCHAIN/../lib/rustlib/src/rust=$STD $flags"
  [ "$units" = - ] || export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$units
  ( cd "$(dirname "$m")" && verb=build; case "$args" in "rustc "*) verb=rustc; args=${args#rustc };; esac; eval "PATH=$P/cross:\$PATH cargo $verb --offline --target x86_64-unknown-linux-gnu --manifest-path $m $args" ) > "$out/$s.log" 2>&1 || { echo "$s failed"; tail -30 "$out/$s.log"; : > "$out/$s.failed"; }
;;
  esac
  unset CARGO_PROFILE_RELEASE_CODEGEN_UNITS RUSTFLAGS; echo "$s $((SECONDS-t))s"
  python3 -B "$P/match.py" "$s" "$out/$s.json.gz" "$WINDOWS" "$OBJOUT" $([ -z "${last:-}" ] || echo "$T/b"); last=
  rm -rf "$tree" "$T/b" "$T/linked" "$T/linked.cargo.log"; export CARGO_TARGET_DIR=$T
done
