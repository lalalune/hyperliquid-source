#!/bin/sh
# build.sh OUT [UNITS]: build the harness offline (std only) and keep its objects in OUT/objs. Nothing is run.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1/objs"
out=$(cd "$1" && pwd)
units=${2:-4}
rustc +1.95.0 -V
CARGO_INCREMENTAL=0 RUSTFLAGS=-Csave-temps cargo +1.95.0 build -q -j4 --release --offline --locked \
    --manifest-path "$here/harness/Cargo.toml" --target-dir "$out/target" --config "profile.release.codegen-units=$units"
for f in "$out"/target/release/deps/*; do
    case $f in *.rcgu.o | *.thin-lto-after-pm.bc) mv "$f" "$out/objs/" ;; esac
done
rm -rf "$out/target"
