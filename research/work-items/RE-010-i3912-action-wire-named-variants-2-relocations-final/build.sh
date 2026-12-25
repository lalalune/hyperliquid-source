#!/bin/bash
# build.sh OUT [PROBE UNITS]...: compile the probes of renamed.py at the codegen-unit counts that windows.json names, with the options and
# the linker stand-in of the first named-variants packet. OUT is a new folder directly below work/. CARGO_TARGET_DIR is emptied after each build.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd); root=$(git -C "$p" rev-parse --show-toplevel); out=$1; shift
first=$root/research/work-items/RE-010-i3912-action-wire-named-variants-relocations-final; t=x86_64-unknown-linux-gnu; export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$root/work/named-variants-target}
[ $# -gt 0 ] || set -- operations 2 operations 4 requests 2 requests 12 requests 16 requests 32 requests 8s
[ -d "$out/requests" ] || python3 "$p/renamed.py" names "$out"
rustc +1.95.0 -V
while [ $# -gt 0 ]; do
  probe=$1 n=$2; shift 2
  [ ! -e "$out/$probe-u$n.json" ] || continue
  features=(); [ "$n" = "${n%s}" ] || features=(--features shared)
  export OBJECTS=$CARGO_TARGET_DIR/objects; rm -rf "$OBJECTS"; mkdir -p "$OBJECTS"
  RUSTFLAGS="-C linker=$first/keep.sh --remap-path-prefix=$root=/src --remap-path-prefix=$root/src/node-runtime/vendor/serde-1.0.229=/home/ubuntu/hl/code_Mainnet/z_vendor/serde" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=${n%s} \
    cargo +1.95.0 build --release --offline --locked --target $t ${features[@]+"${features[@]}"} --manifest-path "$out/$probe/Cargo.toml"
  python3 "$p/renamed.py" extract "$OBJECTS" "$probe" "u$n" "$out"
  rm -rf "$CARGO_TARGET_DIR"
done
