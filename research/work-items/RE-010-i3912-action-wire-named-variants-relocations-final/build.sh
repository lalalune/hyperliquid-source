#!/bin/bash
# build.sh OUT [PROBE UNITS]...: compile the renamed probes (names.py) at the codegen-unit counts that windows.json names, one after
# the other, and take the bodies out with extract.py. OUT is a new folder directly below work/. CARGO_TARGET_DIR is emptied after each build.
# The second path prefix gives the unmodified vendored serde the directory that the panic Locations of node #115 name.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd); root=$(git -C "$p" rev-parse --show-toplevel); out=$1; shift
t=x86_64-unknown-linux-gnu; export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$root/work/named-variants-target}
[ $# -gt 0 ] || set -- operations 2 operations 4 operations 8 operations 32 requests 5 requests 12 requests 16 requests 32 requests 8s requests 16s deployments 16 workspace 16
[ -d "$out/requests" ] || python3 "$p/names.py" "$out"
rustc +1.95.0 -V
while [ $# -gt 0 ]; do
  probe=$1 n=$2; shift 2
  [ ! -e "$out/$probe-u$n.json" ] || continue
  features=(); [ "$n" = "${n%s}" ] || features=(--features shared)
  export OBJECTS=$CARGO_TARGET_DIR/objects; rm -rf "$OBJECTS"; mkdir -p "$OBJECTS"
  RUSTFLAGS="-C linker=$p/keep.sh --remap-path-prefix=$root=/src --remap-path-prefix=$root/src/node-runtime/vendor/serde-1.0.229=/home/ubuntu/hl/code_Mainnet/z_vendor/serde" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=${n%s} \
    cargo +1.95.0 build --release --offline --locked --target $t ${features[@]+"${features[@]}"} --manifest-path "$out/$probe/Cargo.toml"
  python3 "$p/extract.py" "$OBJECTS" "$probe" "u$n" "$out"
  rm -rf "$CARGO_TARGET_DIR"
done
