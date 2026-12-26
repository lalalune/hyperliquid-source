#!/bin/bash
# build.sh OUT HARNESS UNITS [cargo arguments]: build harness/HARNESS offline for Linux with rustc 1.95.0 and leave the objects of its
# programs after thin LTO in OUT/objects. OUT is a new folder. UNITS: codegen units of every crate. No other flag than v0 symbol names, unless an argument -Cllvm-args=... names one;
# nothing is linked or run (link.sh stands in for the linker) and the C code of jemalloc is not compiled. The libraries are the vendored
# copies of this repository, unedited.
set -eu
here=$(cd "$(dirname "$0")" && pwd); root=$here; while [ ! -f "$root/research/byte-windows.json" ]; do root=$(dirname "$root"); done
[ ! -e "$1" ] || { echo "$1 exists already"; exit 1; }
mkdir -p "$1"; out=$(cd "$1" && pwd); h=$2; u=$3; shift 3; T=x86_64-unknown-linux-gnu
cp -R "$here/harness/$h" "$out/src"
[ ! -e "$here/harness/$h/prepare.sh" ] || bash "$here/harness/$h/prepare.sh" "$out/src" "$root"
find "$out/src" -name '*.in' | while read -r f; do sed "s#@ROOT@#$root#" "$f" > "${f%.in}"; done
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$out/target} CARGO_INCREMENTAL=0 OBJECTS=$out/objects CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$u
flags="-C symbol-mangling-version=v0"; a=(); for x in "$@"; do case "$x" in -Cllvm-args=*) flags="$flags $x" ;; *) a+=("$x") ;; esac; done
export RUSTFLAGS=$flags CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=$here/link.sh
cd "$out/src"
cargo +1.95.0 build --release --offline ${LOCKED---locked} --target $T --config "target.$T.jemalloc.rustc-link-lib=[\"c\"]" --config "target.$T.jemalloc.rustc-cfg=[\"prefixed\"]" ${a[@]+"${a[@]}"}
