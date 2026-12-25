#!/bin/bash
# build.sh OUT MODE: build the harness offline with the published serde_json 1.0.152 and rmp-serde 1.3.0 of this repository, as they are,
# and leave the objects after thin LTO in OUT/objects. Nothing is linked or run (link.sh stands in for the linker of the last step).
#   votes    plain rustc 1.95.0, no flag that changes code          vectors   the same and one LLVM option, see README.md
#   control  votes without the one user of collect_str: does NOT give the bodies of #115
set -eu
here=$(cd "$(dirname "$0")" && pwd); root=$here; while [ ! -f "$root/research/byte-windows.json" ]; do root=$(dirname "$root"); done
mkdir -p "$1"; out=$(cd "$1" && pwd); T=x86_64-unknown-linux-gnu; rm -rf "$out/src" "$out/objects"
case $2 in votes) flag= more= ;; vectors) flag=-Cllvm-args=-import-instr-evolution-factor=0.45 more= ;; control) flag= more="--features no_shown" ;; *) exit 2 ;; esac
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$out/target} CARGO_INCREMENTAL=0 CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=$here/link.sh
export RUSTFLAGS="-C symbol-mangling-version=v0 --remap-path-prefix=$out/src=harness --remap-path-prefix=$root=."
unset CARGO_PROFILE_RELEASE_LTO CARGO_PROFILE_RELEASE_CODEGEN_UNITS
cp -R "$here/harness" "$out/src"; sed "s#@ROOT@#$root#" "$here/harness/Cargo.toml.in" > "$out/src/Cargo.toml"
cd "$out/src"; rm -rf "$CARGO_TARGET_DIR/$T/release/deps/h-"*
cargo +1.95.0 rustc --bin h --release --offline --locked --target $T $more -- $flag
mv "$CARGO_TARGET_DIR/$T/release/deps/h-"*.objs "$out/objects"; rm -rf "$out/src" "$CARGO_TARGET_DIR/$T/release/deps/h-"*
