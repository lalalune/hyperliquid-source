#!/usr/bin/env bash
set -eu
p=research/work-items/RE-012-i3911-delay-collect
loc="$p/location/src/lib.rs"
lib="$p/src/lib.rs"
cp "$loc" work/collect-loc.orig
cp "$lib" work/collect-lib.orig
trap 'cp work/collect-loc.orig "$loc"; cp work/collect-lib.orig "$lib"' EXIT
export CARGO_TARGET_DIR="$PWD/work/collect-ctl"
size() {
    cargo +1.95.0 rustc --bin report-rows -j 4 --offline --locked --release \
        --manifest-path "$p/Cargo.toml" -- -C link-arg=-Wl,--emit-relocs 2>/dev/null
    nm -S "$CARGO_TARGET_DIR/release/report-rows" | awk '/SpecFromIter/ {print strtonum("0x" $2)}' | sort -n | tail -1
}
echo "key(self), as committed: $(size)"
sed -i 's/pub fn key(self) -> String/pub fn key(\&self) -> String/' "$loc"
echo "key(&self): $(size)"
for v in 'x.to_owned()' 'String::from(x)' 'x.into()'; do
    cp work/collect-lib.orig "$lib"
    sed -i "s/Site::Named(x) => x.to_string(),/Site::Named(x) => $v,/" "$lib"
    grep -q "Site::Named(x) => $v," "$lib"
    echo "key(&self), Named => $v: $(size)"
done
