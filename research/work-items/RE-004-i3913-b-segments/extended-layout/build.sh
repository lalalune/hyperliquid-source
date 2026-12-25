#!/bin/bash
# From repository root. Keep every build under a new directory.
set -euo pipefail
root=$PWD
packet=research/work-items/RE-004-i3913-b-segments
here=$root/$packet/extended-layout
out=$(mktemp -d "$root/work/fee-pair-XXXXXXXX")
echo "$out"
crate=src/node115-fees/segments
mkdir -p "$out/$crate/src" "$out/$packet" "$out/work"
cp "$crate"/Cargo.lock "$out/$crate/"
cp "$crate"/src/{lib,main}.rs "$out/$crate/src/"
cp "$packet"/{verify.py,records.json,source.hex} "$out/$packet/"
ln -s "$root/tools" "$root/artifacts" "$out/"
cd "$out/$crate"
sed -e "s|path = \"..\"|path = \"$root/src/node115-fees\"|" \
    -e "s|path = \"../../|path = \"$root/src/|g" "$root/$crate/Cargo.toml" >Cargo.toml
export RUSTFLAGS="-C save-temps -Crelocation-model=static"
build() {
    export CARGO_HOME="$out/$1/home" CARGO_TARGET_DIR="$out/$1"
    cargo +1.95.0 build -v --release --locked --offline -j4 >"$out/$1.log" 2>&1
}
build original
cp "$here"/{lib,main}.rs src/
build a
build b
for profile in dev release; do
    cargo +1.95.0 test -v --profile "$profile" --locked --offline -j4 >"$out/$profile.log" 2>&1
done
