#!/bin/bash
# build.sh OUT HARNESS UNITS [FEATURES] [BIN...]: stage HARNESS (stage.py), build it offline for Linux with rustc 1.95.0 and leave the
# objects after thin LTO in OUT/objects/PROGRAM. UNITS: codegen units of every crate, or
# LIBRARIES+PROGRAM for one program. No flag but v0 symbol names; nothing is linked or run.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"; out=$(cd "$1" && pwd); h=$2; u=$3; f=${4:-}; shift 3; [ $# = 0 ] || shift
b=(); for x in "$@"; do b+=(--bin "$x"); done
python3 "$here/stage.py" "$h" "$out"
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$out/target} CARGO_INCREMENTAL=0 OBJECTS=$out/objects CARGO_PROFILE_RELEASE_CODEGEN_UNITS=${u%+*}
rm -rf "$OBJECTS"; mkdir -p "$OBJECTS"
export RUSTFLAGS="-C symbol-mangling-version=v0" CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=$here/link.sh
cd "$out/src-tree"; L=--locked
[ -f Cargo.lock ] || { L=; cargo +1.95.0 generate-lockfile --offline; mkdir -p "$here/locks"; cp Cargo.lock "$here/locks/$h.lock"; }
c=build; w=(); case $u in *+*) c=rustc; w=(-- "-Ccodegen-units=${u#*+}");; esac
cargo +1.95.0 $c --release --offline $L --target x86_64-unknown-linux-gnu ${f:+--features $f} ${b[@]+"${b[@]}"} ${w[@]+"${w[@]}"}
rm -rf "$out/src-tree"
