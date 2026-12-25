#!/bin/bash
# build.sh OUT [reload] [initial]: compile the two JSON readers of the IP limiter configuration with the published serde_json 1.0.152 and keep the
# objects in OUT/reload and OUT/initial. Offline, rustc 1.95.0, target x86_64-unknown-linux-gnu. Works on macOS and Linux: cross/ keeps the
# objects that would be linked, so no Linux linker or C compiler is needed. Nothing built is run.
#   reload   0x526d450: harness/, which compiles the unchanged src/ of RE-002-node115-elf-json-struct-readers
#   initial  0x477ad40: build.sh of RE-012-i3911-alert-decoder, unchanged; src/net-utils/Cargo.lock names serde_json 1.0.152
set -euo pipefail
P=$(cd "$(dirname "$0")" && pwd); R=$(cd "$P" && while [ ! -e research/byte-windows.json ]; do cd ..; done; pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd); shift; [ $# -gt 0 ] || set -- reload initial
T=${CARGO_TARGET_DIR:?folder for the build}
export CROSS_TOOLCHAIN=${CROSS_TOOLCHAIN:-$(dirname "$(rustup which --toolchain 1.95.0 rustc)")} CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0
J=src/global-constants/vendor/serde_json-1.0.152
# only the folder in front of the library files; file name, line and column come from the library source
export REMAP="--remap-path-prefix=$R/$J=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
for k in "$@"; do
  rm -rf "${T:?}/w" "${out:?}/$k"; mkdir -p "$T/w" "$out/$k"; export OBJOUT=$out/$k
  case $k in
  reload)
    mkdir "$T/w/h"; sed "s|@ROOT@|$R|" "$P/harness/Cargo.toml.in" > "$T/w/h/Cargo.toml"; cp "$P/harness/Cargo.lock" "$T/w/h/"
    CARGO_TARGET_DIR=$T/w/t RUSTFLAGS=-Csymbol-mangling-version=v0 "$P/cross/cargo" build --manifest-path "$T/w/h/Cargo.toml" --offline --locked --release;;
  initial)
    ( unset CARGO_TARGET_DIR; cd "$R" && PATH=$P/cross:$PATH bash research/work-items/RE-012-i3911-alert-decoder/build.sh "$T/w/a" );;
  esac
  rm -f "$OBJOUT.cargo.log"
  echo "$k: $(find "$out/$k" -name '*.o' | wc -l | tr -d ' ') objects"
done
rm -rf "${T:?}/w"
