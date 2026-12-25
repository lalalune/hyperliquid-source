#!/bin/sh
# build.sh OUT [UNITS]: build the probe offline from the vendored sources and keep its objects in OUT/objs. Nothing is run.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1/objs"
out=$(cd "$1" && pwd)
units=${2:-8}
rustc +1.95.0 -V
CARGO_INCREMENTAL=0 RUSTFLAGS=-Csave-temps cargo +1.95.0 build -q -j4 --release --offline --locked \
    --manifest-path "$here/probe/Cargo.toml" --target-dir "$out/target" \
    --config "profile.release.package.par-extend.codegen-units=$units" 2>"$out/build.err" || { cat "$out/build.err"; exit 1; }
for f in "$out"/target/release/deps/par_extend-*; do
    case $f in *.rcgu.o | *.thin-lto-after-pm.bc) mv "$f" "$out/objs/" ;; esac
done
rm -rf "$out/target"
